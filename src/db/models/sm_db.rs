//! How the Secrets Manager runs its transactions on SQLite, MySQL, MariaDB and PostgreSQL.
//!
//! Every writing transaction first locks the row of each organization it acts in, so that the writes of one
//! organization happen one after the other, and none happens once it is switched off. Reads see one state and lock
//! nothing. None of this may run inside a transaction of the password manager.
//!
//! Inside a transaction every database error is returned. PostgreSQL answers the commit of a failed transaction
//! without an error, and MySQL ends the transaction on a deadlock, so a swallowed one would lose writes silently.

use std::{
    cell::Cell,
    collections::HashSet,
    time::{Duration, Instant},
};

#[cfg(any(mysql, postgresql))]
use diesel::connection::SimpleConnection;
use diesel::{prelude::*, result::DatabaseErrorKind, result::Error as DieselError};
use serde::{Deserialize, Deserializer};

#[cfg(any(mysql, postgresql))]
use crate::db::schema::sm_organizations;
use crate::{
    api::ApiResult,
    db::DbConnInner,
    error::{Error, MapResult},
};

#[cfg(sqlite)]
use super::SmProjectId;
use super::{CipherId, GroupId, MembershipId, OrganizationId};

const MAX_TRIES: usize = 3;
/// For all tries of one write together, and all the locks they wait for
const MAX_WAIT: Duration = Duration::from_secs(5);
/// Our own lock timeout, for when [`MAX_WAIT`] is over
const WAIT_OVER: &str = "The time to wait for locks is over";
const SM_BUSY: &str = "The database is busy. Try again.";

#[derive(Debug)]
pub enum SmTxError {
    /// A lock was not free in time, or every try failed
    Busy(DieselError),
    Db(DieselError),
}

impl SmTxError {
    pub fn into_error(self, what: &str) -> Error {
        match self {
            Self::Busy(e) => {
                let log = format!("{what}: {e}");
                error!("{SM_BUSY} {log}");
                Error::new(SM_BUSY, log).with_code(503)
            }
            Self::Db(e) => Err::<(), _>(e).map_res(what).unwrap_err(),
        }
    }
}

/// The result of [`sm_write`], with `off` if the organization is off.
pub fn sm_result<T>(result: Result<Option<T>, SmTxError>, off: T, what: &str) -> ApiResult<T> {
    match result {
        Ok(value) => Ok(value.unwrap_or(off)),
        Err(e) => Err(e.into_error(what)),
    }
}

/// A deadlock, or somebody else was faster: the next try sees the new state.
///
/// Diesel gives a deadlock of PostgreSQL and the lock timeouts no kind of their own, and the server may translate
/// their messages. So with `unknown_too`, every error without a kind counts: nothing is committed, and after the last
/// try the answer is that the database is busy.
fn is_retryable(error: &DieselError, unknown_too: bool) -> bool {
    match error {
        DieselError::DatabaseError(
            DatabaseErrorKind::SerializationFailure
            | DatabaseErrorKind::UniqueViolation
            | DatabaseErrorKind::ForeignKeyViolation,
            _,
        ) => true,
        DieselError::DatabaseError(DatabaseErrorKind::Unknown, info) => {
            unknown_too || info.message().contains("deadlock detected")
        }
        _ => false,
    }
}

/// Of MySQL, MariaDB and PostgreSQL, which have no kind of their own either.
fn is_lock_timeout(error: &DieselError) -> bool {
    matches!(error, DieselError::DatabaseError(_, info)
        if info.message().contains("Lock wait timeout exceeded")
            || info.message().contains("canceling statement due to lock timeout")
            || info.message() == WAIT_OVER)
}

/// `attempt` also says whether everything but the commit was done. A failed commit is not tried again.
fn retry<T>(
    deadline: Instant,
    unknown_too: bool,
    mut attempt: impl FnMut() -> (QueryResult<T>, bool),
) -> Result<T, SmTxError> {
    let mut tries = 1;
    loop {
        let (result, is_body_done) = attempt();
        let error = match result {
            Ok(value) => return Ok(value),
            Err(e) => e,
        };
        if is_lock_timeout(&error) {
            return Err(SmTxError::Busy(error));
        }
        if is_body_done || !is_retryable(&error, unknown_too) {
            return Err(SmTxError::Db(error));
        }
        if tries == MAX_TRIES || Instant::now() >= deadline {
            return Err(SmTxError::Busy(error));
        }
        tries += 1;
    }
}

thread_local! {
    /// Of the write transaction which runs on this thread
    static DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Before each statement which can wait for a lock: it gets what is left of [`MAX_WAIT`].
#[cfg_attr(
    not(any(mysql, postgresql)),
    expect(clippy::needless_pass_by_ref_mut, reason = "the other databases run a statement on it")
)]
fn limit_wait(conn: &mut DbConnInner) -> QueryResult<()> {
    let Some(deadline) = DEADLINE.get() else {
        return Ok(());
    };
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(DieselError::DatabaseError(DatabaseErrorKind::Unknown, Box::new(WAIT_OVER.to_owned())));
    }
    match conn {
        // Whole seconds only
        #[cfg(mysql)]
        DbConnInner::Mysql(_) => {
            let seconds = left.as_millis().div_ceil(1000);
            conn.batch_execute(&format!("SET SESSION innodb_lock_wait_timeout = {seconds}"))
        }
        #[cfg(postgresql)]
        DbConnInner::Postgresql(_) => {
            conn.batch_execute(&format!("SET LOCAL lock_timeout = {}", left.as_millis().max(1)))
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => Ok(()),
    }
}

#[derive(Clone, Copy)]
enum Isolation {
    /// Each statement sees what is committed, also what was written while it waited for a lock
    Write,
    /// All statements see one state
    Read,
}

#[cfg(mysql)]
fn mysql_transaction<T>(
    conn: &mut DbConnInner,
    isolation: Isolation,
    body: impl FnOnce(&mut DbConnInner) -> QueryResult<T>,
) -> QueryResult<T> {
    // Without SESSION this is only about the next transaction
    let level = match isolation {
        Isolation::Write => "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
        Isolation::Read => "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ",
    };
    if matches!(isolation, Isolation::Read) {
        conn.batch_execute(level)?;
        return conn.transaction(body);
    }
    conn.batch_execute("SET @sm_lock_wait = @@SESSION.innodb_lock_wait_timeout")?;
    let result = conn.batch_execute(level).and_then(|()| conn.transaction(body));
    // The connection goes back to the pool
    if let Err(e) = conn.batch_execute("SET SESSION innodb_lock_wait_timeout = @sm_lock_wait") {
        error!("Secrets Manager: setting the lock wait timeout back failed: {e}");
    }
    result
}

fn transaction<T>(
    conn: &mut DbConnInner,
    isolation: Isolation,
    body: impl FnOnce(&mut DbConnInner) -> QueryResult<T>,
) -> QueryResult<T> {
    match conn {
        #[cfg(mysql)]
        DbConnInner::Mysql(_) => mysql_transaction(conn, isolation, body),
        #[cfg(postgresql)]
        DbConnInner::Postgresql(_) => conn.transaction(|conn| {
            conn.batch_execute(match isolation {
                Isolation::Write => "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
                Isolation::Read => "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ",
            })?;
            body(conn)
        }),
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            // One writer at a time and a read is from one state anyway
            let _ = isolation;
            conn.transaction(body)
        }
    }
}

/// A read transaction: all of `body` sees one state, and nothing is locked.
pub fn sm_read<T>(conn: &mut DbConnInner, body: impl FnOnce(&mut DbConnInner) -> QueryResult<T>) -> QueryResult<T> {
    transaction(conn, Isolation::Read, body)
}

pub fn sm_is_sqlite(conn: &DbConnInner) -> bool {
    match conn {
        #[cfg(mysql)]
        DbConnInner::Mysql(_) => false,
        #[cfg(postgresql)]
        DbConnInner::Postgresql(_) => false,
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => true,
    }
}

/// MySQL or MariaDB.
pub fn sm_is_mysql(conn: &DbConnInner) -> bool {
    match conn {
        #[cfg(mysql)]
        DbConnInner::Mysql(_) => true,
        #[cfg(postgresql)]
        DbConnInner::Postgresql(_) => false,
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => false,
    }
}

/// An id of a request body. PostgreSQL refuses a NUL byte in any text, such an id has to look like any other one which
/// doesn't exist.
pub fn sm_body_id<'de, D: Deserializer<'de>, T: From<String>>(deserializer: D) -> Result<T, D::Error> {
    String::deserialize(deserializer).map(|id| T::from(id.replace('\0', "\u{fffd}")))
}

/// For a single statement outside of any transaction which deletes or changes rows of ours. With its default isolation,
/// MySQL would lock more than those rows: the gaps around them, and what a subquery reads, also in a table of the
/// official project.
#[cfg_attr(not(mysql), expect(clippy::needless_pass_by_ref_mut, reason = "MySQL runs a statement on it"))]
pub fn sm_next_statement_read_committed(conn: &mut DbConnInner) {
    match conn {
        #[cfg(mysql)]
        DbConnInner::Mysql(_) => {
            if let Err(e) = conn.batch_execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED") {
                error!("Secrets Manager: setting the isolation level failed: {e}");
            }
        }
        #[cfg(postgresql)]
        DbConnInner::Postgresql(_) => {}
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {}
    }
}

/// A write without an effect, as the first statement of a transaction: SQLite then keeps everybody else from writing,
/// so that what is read and checked after it stays true until the end.
#[cfg(sqlite)]
fn lock_for_writing(conn: &mut DbConnInner) -> QueryResult<()> {
    use crate::db::schema::sm_projects;

    let nothing = SmProjectId::from(String::new());
    diesel::update(sm_projects::table.filter(sm_projects::uuid.eq(nothing)))
        .set(sm_projects::updated_at.eq(sm_projects::updated_at))
        .execute(conn)?;
    Ok(())
}

#[cfg(any(mysql, postgresql, test))]
/// Everybody locks in the same order, so that two writes of several organizations can't wait for each other.
fn lock_order<'a>(orgs: &[&'a OrganizationId]) -> Vec<&'a OrganizationId> {
    let mut orgs = orgs.to_vec();
    orgs.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    orgs.dedup();
    orgs
}

/// Locks the rows of the organizations, and returns those which are on.
///
/// SQLite has no locks for rows and one writer at a time: nothing can be switched off until the end, and every write
/// checks what its actor may do, which is nothing while it is off. So it returns all of them.
fn lock_organizations(conn: &mut DbConnInner, orgs: &[&OrganizationId]) -> QueryResult<HashSet<OrganizationId>> {
    match conn {
        #[cfg(mysql)]
        DbConnInner::Mysql(_) => lock_rows(conn, orgs),
        #[cfg(postgresql)]
        DbConnInner::Postgresql(_) => lock_rows(conn, orgs),
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            lock_for_writing(conn)?;
            Ok(orgs.iter().map(|org| (*org).clone()).collect())
        }
    }
}

#[cfg(any(mysql, postgresql))]
fn lock_rows(conn: &mut DbConnInner, orgs: &[&OrganizationId]) -> QueryResult<HashSet<OrganizationId>> {
    let mut on = HashSet::new();
    for org in lock_order(orgs) {
        let row = sm_organizations::table
            .filter(sm_organizations::org_uuid.eq(org))
            .select((sm_organizations::org_uuid, sm_organizations::enabled));
        limit_wait(conn)?;
        let found: Option<(OrganizationId, bool)> = match conn {
            #[cfg(mysql)]
            DbConnInner::Mysql(conn) => row.for_update().first(conn).optional()?,
            #[cfg(postgresql)]
            DbConnInner::Postgresql(conn) => row.for_update().first(conn).optional()?,
            #[cfg(sqlite)]
            DbConnInner::Sqlite(_) => unreachable!("only for the other databases"),
        };
        // The database may ignore case
        if found.is_some_and(|(found, enabled)| enabled && found == *org) {
            on.insert(org.clone());
        }
    }
    Ok(on)
}

fn write<T>(
    conn: &mut DbConnInner,
    orgs: &[&OrganizationId],
    even_if_off: bool,
    mut body: impl FnMut(&mut DbConnInner, &HashSet<OrganizationId>) -> QueryResult<T>,
) -> Result<Option<T>, SmTxError> {
    let deadline = Instant::now() + MAX_WAIT;
    let unknown_too = !sm_is_sqlite(conn);
    DEADLINE.set(Some(deadline));
    let result = retry(deadline, unknown_too, || {
        let mut is_body_done = false;
        let result = transaction(conn, Isolation::Write, |conn| {
            let on = lock_organizations(conn, orgs)?;
            if on.is_empty() && !orgs.is_empty() && !even_if_off {
                return Ok(None);
            }
            let value = body(conn, &on)?;
            is_body_done = true;
            Ok(Some(value))
        });
        (result, is_body_done)
    });
    DEADLINE.set(None);
    result
}

/// A write transaction for these organizations. `body` gets those which are on, and must leave out what is of another
/// one. It can run more than once. `None` without running it if all are off, then nothing is written. On SQLite it gets all
/// of them, see [`lock_organizations`].
pub fn sm_write<T>(
    conn: &mut DbConnInner,
    orgs: &[&OrganizationId],
    body: impl FnMut(&mut DbConnInner, &HashSet<OrganizationId>) -> QueryResult<T>,
) -> Result<Option<T>, SmTxError> {
    write(conn, orgs, false, body)
}

/// [`sm_write`] which also runs while all of them are off: for the switch itself, and the repair at start.
pub fn sm_write_even_if_off<T>(
    conn: &mut DbConnInner,
    orgs: &[&OrganizationId],
    mut body: impl FnMut(&mut DbConnInner) -> QueryResult<T>,
) -> Result<T, SmTxError> {
    write(conn, orgs, true, |conn, _| body(conn)).map(|value| value.expect("the body always runs"))
}

/// A shared lock on a row of MySQL or MariaDB. Diesel writes `FOR SHARE`, which MariaDB doesn't have.
#[cfg(mysql)]
fn mysql_share_lock(conn: &mut MysqlConnection, statement: &'static str, uuid: &str) -> QueryResult<()> {
    #[derive(QueryableByName)]
    struct Locked {
        #[diesel(sql_type = diesel::sql_types::Text)]
        #[expect(dead_code, reason = "only the lock counts")]
        uuid: String,
    }
    diesel::sql_query(statement).bind::<diesel::sql_types::Text, _>(uuid).load::<Locked>(conn)?;
    Ok(())
}

// The parent locks: a row of the official project which we are going to refer to can't be deleted until the end of the
// transaction. A row which doesn't exist is no error, the checks after it find that it is gone. SQLite has one writer
// at a time anyway. PostgreSQL lets the row be saved meanwhile, which counts as a save after our write.

pub fn sm_lock_cipher(conn: &mut DbConnInner, uuid: &CipherId) -> QueryResult<()> {
    limit_wait(conn)?;
    match conn {
        #[cfg(mysql)]
        DbConnInner::Mysql(conn) => {
            mysql_share_lock(conn, "SELECT uuid FROM ciphers WHERE uuid = ? LOCK IN SHARE MODE", uuid)
        }
        #[cfg(postgresql)]
        DbConnInner::Postgresql(conn) => {
            use crate::db::schema::ciphers;
            ciphers::table
                .filter(ciphers::uuid.eq(uuid))
                .select(ciphers::uuid)
                .for_key_share()
                .load::<CipherId>(conn)?;
            Ok(())
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = uuid;
            Ok(())
        }
    }
}

pub fn sm_lock_member(conn: &mut DbConnInner, uuid: &MembershipId) -> QueryResult<()> {
    limit_wait(conn)?;
    match conn {
        #[cfg(mysql)]
        DbConnInner::Mysql(conn) => {
            mysql_share_lock(conn, "SELECT uuid FROM users_organizations WHERE uuid = ? LOCK IN SHARE MODE", uuid)
        }
        #[cfg(postgresql)]
        DbConnInner::Postgresql(conn) => {
            use crate::db::schema::users_organizations;
            users_organizations::table
                .filter(users_organizations::uuid.eq(uuid))
                .select(users_organizations::uuid)
                .for_key_share()
                .load::<MembershipId>(conn)?;
            Ok(())
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = uuid;
            Ok(())
        }
    }
}

pub fn sm_lock_group(conn: &mut DbConnInner, uuid: &GroupId) -> QueryResult<()> {
    limit_wait(conn)?;
    match conn {
        #[cfg(mysql)]
        DbConnInner::Mysql(conn) => {
            mysql_share_lock(conn, "SELECT uuid FROM `groups` WHERE uuid = ? LOCK IN SHARE MODE", uuid)
        }
        #[cfg(postgresql)]
        DbConnInner::Postgresql(conn) => {
            use crate::db::schema::groups;
            groups::table.filter(groups::uuid.eq(uuid)).select(groups::uuid).for_key_share().load::<GroupId>(conn)?;
            Ok(())
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = uuid;
            Ok(())
        }
    }
}

#[cfg(all(test, sqlite))]
mod tests {
    use super::*;

    fn database_error(kind: DatabaseErrorKind, message: &str) -> DieselError {
        DieselError::DatabaseError(kind, Box::new(message.to_owned()))
    }

    /// Fails with `error` until `fails` tries are done. Returns the result and the number of tries.
    fn attempts(fails: usize, is_body_done: bool, error: impl Fn() -> DieselError) -> (Result<(), SmTxError>, usize) {
        let mut tries = 0;
        let result = retry(Instant::now() + MAX_WAIT, false, || {
            tries += 1;
            (
                if tries > fails {
                    Ok(())
                } else {
                    Err(error())
                },
                is_body_done,
            )
        });
        (result, tries)
    }

    #[test]
    fn a_write_is_tried_again_only_if_that_can_help() {
        use DatabaseErrorKind::{ForeignKeyViolation, SerializationFailure, UniqueViolation, Unknown};

        type Kind = fn() -> DatabaseErrorKind;
        let errors: [(Kind, &str); 4] = [
            (|| SerializationFailure, "Deadlock found when trying to get lock"),
            (|| UniqueViolation, "Duplicate entry"),
            (|| ForeignKeyViolation, "a foreign key constraint fails"),
            (|| Unknown, "deadlock detected"),
        ];
        for (kind, message) in errors {
            let (result, tries) = attempts(1, false, || database_error(kind(), message));
            assert!(result.is_ok() && tries == 2, "{message}");
            let (result, tries) = attempts(9, false, || database_error(kind(), message));
            assert!(matches!(result, Err(SmTxError::Busy(_))) && tries == MAX_TRIES, "{message}");
            // The commit failed
            let (result, tries) = attempts(9, true, || database_error(kind(), message));
            assert!(matches!(result, Err(SmTxError::Db(_))) && tries == 1, "{message}");
        }
        for message in ["Lock wait timeout exceeded; try restarting", "canceling statement due to lock timeout"] {
            let (result, tries) = attempts(9, false, || database_error(Unknown, message));
            assert!(matches!(result, Err(SmTxError::Busy(_))) && tries == 1, "{message}");
        }
        let (result, tries) = attempts(9, false, || DieselError::RollbackTransaction);
        assert!(matches!(result, Err(SmTxError::Db(DieselError::RollbackTransaction))) && tries == 1);
        let (result, tries) = attempts(9, false, || database_error(Unknown, "disk I/O error"));
        assert!(matches!(result, Err(SmTxError::Db(_))) && tries == 1);
    }

    #[test]
    fn the_other_databases_try_an_error_without_a_kind_again() {
        let translated = || database_error(DatabaseErrorKind::Unknown, "Verklemmung entdeckt");
        let mut tries = 0;
        let result: Result<(), _> = retry(Instant::now() + MAX_WAIT, true, || {
            tries += 1;
            (Err(translated()), false)
        });
        assert!(matches!(result, Err(SmTxError::Busy(_))) && tries == MAX_TRIES);
    }

    #[test]
    fn nothing_is_tried_again_once_the_time_to_wait_is_over() {
        let mut tries = 0;
        let result: Result<(), _> = retry(Instant::now(), false, || {
            tries += 1;
            (Err(database_error(DatabaseErrorKind::SerializationFailure, "deadlock")), false)
        });
        assert!(matches!(result, Err(SmTxError::Busy(_))) && tries == 1);
    }

    #[test]
    fn organizations_are_locked_once_each_in_the_order_of_their_bytes() {
        let [upper, lower, last] = ["B", "a", "b"].map(|id| OrganizationId::from(id.to_owned()));
        assert_eq!(lock_order(&[&last, &lower, &upper, &lower]), [&upper, &lower, &last]);
    }
}
