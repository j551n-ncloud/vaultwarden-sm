//! The Secrets Manager through Rocket, with the real log setup: what gets into the server log and what doesn't, the
//! limit of the machine logins, and the limits against a full disk.

use diesel::connection::SimpleConnection as _;
use rocket::{
    http::{ContentType, Header},
    local::asynchronous::Client,
};
use serde_json::{Value, json};

use crate::{
    api,
    api::{WS_ANONYMOUS_SUBSCRIPTIONS, WS_USERS},
    auth::initialize_keys,
    db::{
        models::{SmAccessPolicy, SmAccessToken, SmActor, SmProject, SmServiceAccount},
        test_db::{self, TestDb},
    },
    init_logging,
};

const BODY_MARKER: &str = "plaintext-marker-5a1d";

/// Of the form the server expects from the clients.
fn encrypted(text: &str) -> String {
    let part = |text: String| data_encoding::BASE64.encode(text.as_bytes());
    format!("2.{}|{}|{}", part("i".repeat(16)), part(format!("{text:16}")), part("m".repeat(32)))
}

/// Runs with a data folder and a log file of its own.
fn run(env: &[(&str, &str)], test: impl AsyncFnOnce(&TestDb, &std::path::Path)) {
    let folder = std::env::temp_dir().join(format!("vaultwarden-test-{}", crate::util::get_uuid()));
    std::fs::create_dir(&folder).unwrap();
    // Only for the process which starts the test, the child has its folder already
    let log_file = folder.join("log");
    let mut all = vec![("DATA_FOLDER", folder.to_str().unwrap()), ("LOG_FILE", log_file.to_str().unwrap())];
    all.extend_from_slice(env);
    test_db::run_with_env(&all, async |db| {
        let log_file = std::env::var("LOG_FILE").unwrap();
        drop(crate::db::ACTIVE_DB_TYPE.set(crate::db::DbConnType::Sqlite));
        initialize_keys().await.unwrap();
        test(db, std::path::Path::new(&log_file)).await;
    });
    std::fs::remove_dir_all(folder).unwrap();
}

async fn client(db: &TestDb) -> Client {
    let rocket = rocket::build()
        .manage(db.db_pool())
        .manage(std::sync::Arc::clone(&WS_USERS))
        .manage(std::sync::Arc::clone(&WS_ANONYMOUS_SUBSCRIPTIONS))
        .mount("/api", api::core_routes())
        .mount("/identity", api::identity_routes());
    Client::untracked(rocket).await.unwrap()
}

async fn post_form(client: &Client, body: String) -> (u16, String) {
    let request = client.post("/identity/connect/token").header(ContentType::Form).body(body);
    let response = request.remote("127.0.0.1:1".parse().unwrap()).dispatch().await;
    (response.status().code, response.into_string().await.unwrap_or_default())
}

/// A machine account which may write one project, with a session from a real login.
struct Machine {
    org: String,
    project: String,
    account: String,
    token: String,
    client_secret: String,
    bearer: String,
}

async fn machine(client: &Client, db: &TestDb) -> Machine {
    let conn = db.conn();
    let org = test_db::sm_organization(&conn).await.uuid;
    let project = SmProject::new(org.clone(), encrypted("project"));
    assert!(project.insert(SmActor::Unchecked, &conn).await.unwrap());
    let account = SmServiceAccount::new(org.clone(), encrypted("name"));
    let policy = SmAccessPolicy {
        service_account_uuid: account.uuid.clone(),
        project_uuid: project.uuid.clone(),
        can_write: true,
    };
    assert!(account.insert(SmActor::Unchecked, &[policy], &conn).await.unwrap());
    let (token, client_secret) = SmAccessToken::new(account.uuid.clone(), "n".into(), "p".into(), "k".into(), None);
    assert!(token.insert(SmActor::Unchecked, &conn).await.unwrap());
    drop(conn);

    let token = token.uuid.to_string();
    let form =
        format!("grant_type=client_credentials&scope=api.secrets&client_id={token}&client_secret={client_secret}");
    let (status, answer) = post_form(client, form).await;
    assert_eq!(status, 200, "{answer}");
    let answer: Value = serde_json::from_str(&answer).unwrap();
    Machine {
        org: org.to_string(),
        project: project.uuid.to_string(),
        account: account.uuid.to_string(),
        token,
        client_secret,
        bearer: format!("Bearer {}", answer["access_token"].as_str().unwrap()),
    }
}

impl Machine {
    async fn send(&self, client: &Client, method: rocket::http::Method, path: String, body: String) -> (u16, Value) {
        let request = client
            .req(method, path)
            .header(ContentType::JSON)
            .header(Header::new("Authorization", self.bearer.clone()))
            .body(body)
            .remote("127.0.0.1:1".parse().unwrap());
        let response = request.dispatch().await;
        let status = response.status().code;
        let body = response.into_string().await.unwrap_or_default();
        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    fn secret(&self, key: &str, value: &str, note: &str) -> String {
        json!({"key": key, "value": value, "note": note, "projectIds": [self.project]}).to_string()
    }

    async fn create(&self, client: &Client, body: String) -> (u16, Value) {
        let path = format!("/api/organizations/{}/secrets", self.org);
        self.send(client, rocket::http::Method::Post, path, body).await
    }
}

#[test]
fn the_log_names_the_token_and_never_a_body_or_a_client_secret() {
    // Also with everything turned on, and with the target of the bodies asked for by name
    let level = "trace,vaultwarden::api::core::secrets_manager::_=trace";
    run(&[("ORG_EVENTS_ENABLED", "true"), ("LOG_LEVEL", level)], async |db, log_file| {
        use rocket::http::Method::{Post, Put};

        init_logging().unwrap();
        let client = client(db).await;
        let machine = machine(&client, db).await;
        let create = format!("/api/organizations/{}/secrets", machine.org);
        let secret = "/api/secrets/00000000-0000-0000-0000-000000000000";
        let missing_note = format!(r#"{{"key":"db","value":"{BODY_MARKER}"}}"#);
        let broken = format!(r#"{{"key":"db","value":"{BODY_MARKER}"x"}}"#);
        let wrong_type = format!(r#"{{"value":["{BODY_MARKER}"]}}"#);
        for (method, path, body, status) in [
            (Post, create.clone(), missing_note, 422),
            (Post, create.clone(), broken.clone(), 400),
            (Put, secret.to_owned(), wrong_type.clone(), 422),
            (Put, format!("{secret}/versions/restore"), broken, 400),
            (Post, "/api/secrets/delete".to_owned(), wrong_type, 422),
        ] {
            assert_eq!(machine.send(&client, method, path.clone(), body).await.0, status, "{path}");
        }

        // An event which can't be saved is in the log instead
        let conn = db.conn();
        conn.run(move |c| {
            c.batch_execute("CREATE TRIGGER no_events BEFORE INSERT ON event BEGIN SELECT RAISE(ABORT, 'no'); END")
        })
        .await
        .unwrap();
        let body = machine.secret(&encrypted("key"), &encrypted("value"), &encrypted("note"));
        let (status, created) = machine.create(&client, body).await;
        assert_eq!(status, 200, "{created}");

        log::logger().flush();
        let log = std::fs::read_to_string(log_file).unwrap();
        let (token, account) = (&machine.token, &machine.account);
        assert!(!log.contains(BODY_MARKER), "{log}");
        // Only our own lines: on the level `trace` Rocket writes every field of every form, also of each login
        for line in log.lines().filter(|line| line.contains("[vaultwarden::")) {
            assert!(!line.contains(&machine.client_secret), "{line}");
        }
        assert!(!log.contains(&encrypted("value")), "{log}");
        assert!(log.contains(&format!("Machine account {account} logged in successfully. Token: {token}.")), "{log}");
        assert!(log.contains(&format!("Machine account {account} uses access token {token}: POST {create}.")), "{log}");
        let lost = log.lines().find(|line| line.contains("An event can't be saved")).expect("No line for the event");
        let secret = format!("secret {}", created["id"].as_str().unwrap());
        for part in [secret, format!("machine account {account}"), format!("organization {}", machine.org)] {
            assert!(lost.contains(&part), "{lost}");
        }
    });
}

#[test]
fn machines_and_persons_have_login_limits_of_their_own() {
    let env = [
        ("LOGIN_RATELIMIT_SECONDS", "600"),
        ("LOGIN_RATELIMIT_MAX_BURST", "1"),
        ("SM_LOGIN_RATELIMIT_SECONDS", "600"),
        ("SM_LOGIN_RATELIMIT_MAX_BURST", "2"),
    ];
    run(&env, async |db, _| {
        let client = client(db).await;
        let form = |scope: &str| {
            format!("grant_type=client_credentials&scope={scope}&client_id=x&client_secret=x&device_identifier=x")
        };
        let machine = async || post_form(&client, form("api.secrets")).await.0;
        let person = async || post_form(&client, form("api")).await.0;

        assert_eq!((machine().await, machine().await, machine().await), (400, 400, 429));
        assert_ne!(person().await, 429);
        assert_eq!(person().await, 429);
        assert_eq!(machine().await, 429);
    });
}

#[test]
fn the_limits_against_a_full_disk_come_from_the_settings() {
    let env = [
        ("SM_MAX_NAME_LENGTH", "100"),
        ("SM_MAX_VALUE_LENGTH", "200"),
        ("SM_MAX_NOTE_LENGTH", "120"),
        ("SM_MAX_SECRETS_PER_ORGANIZATION", "2"),
        ("SM_MAX_SECRET_VERSIONS", "2"),
    ];
    run(&env, async |db, _| {
        use rocket::http::Method::{Get, Post, Put};

        let client = client(db).await;
        let machine = machine(&client, db).await;
        let long = |len: usize| encrypted(&"x".repeat(len));
        let small = encrypted("small");
        for (body, name) in [
            (machine.secret(&long(60), &small, &small), "SM_MAX_NAME_LENGTH"),
            (machine.secret(&small, &long(120), &small), "SM_MAX_VALUE_LENGTH"),
            (machine.secret(&small, &small, &long(60)), "SM_MAX_NOTE_LENGTH"),
        ] {
            let (status, answer) = machine.create(&client, body).await;
            assert_eq!(status, 400);
            assert!(answer["message"].as_str().unwrap().contains(name), "{answer}");
        }

        let body = machine.secret(&small, &small, &small);
        let (status, first) = machine.create(&client, body.clone()).await;
        assert_eq!(status, 200, "{first}");
        let path = format!("/api/secrets/{}", first["id"].as_str().unwrap());
        for change in [json!({"value": long(120)}), json!({"note": long(60)}), json!({"key": long(60)})] {
            assert_eq!(machine.send(&client, Put, path.clone(), change.to_string()).await.0, 400);
        }
        for value in ["one", "two", "three"] {
            let change = json!({"value": encrypted(value)}).to_string();
            assert_eq!(machine.send(&client, Put, path.clone(), change).await.0, 200);
        }
        let (_, versions) = machine.send(&client, Get, format!("{path}/versions"), String::new()).await;
        let kept: Vec<&Value> = versions["data"].as_array().unwrap().iter().map(|v| &v["value"]).collect();
        assert_eq!(kept, [&json!(encrypted("two")), &json!(encrypted("one"))]);

        // Those in the trash count too
        assert_eq!(machine.create(&client, body.clone()).await.0, 200);
        let ids = json!([first["id"]]).to_string();
        assert_eq!(machine.send(&client, Post, "/api/secrets/delete".to_owned(), ids).await.0, 200);
        let (status, answer) = machine.create(&client, body).await;
        assert_eq!(status, 400);
        assert!(answer["message"].as_str().unwrap().contains("SM_MAX_SECRETS_PER_ORGANIZATION"), "{answer}");
    });
}
