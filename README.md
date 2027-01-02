# Vaultwarden with a Secrets Manager

This repository is an unofficial fork of [Vaultwarden](https://github.com/dani-garcia/vaultwarden).
It adds a Secrets Manager: a place for the secrets that programs use, for example API keys and database passwords.

WARNING: This is a hobby project and a proof of concept.
No independent expert has examined the security of the code.
Do not use it for real passwords or real secrets.

This project is not associated with Vaultwarden, Bitwarden or Bitwarden, Inc.

## What the fork adds

| Part | Description |
|---|---|
| Projects and secrets | An Owner or Admin of an organization keeps secrets in projects. The clients encrypt all names and values. The server cannot read them. |
| Machine accounts | A program gets an access token. The token can read or write the projects that you select. |
| `vwsm` | A command line tool for machines, CI jobs and AI agents. See [vaultwarden-sm-tools](https://github.com/j551n-ncloud/vaultwarden-sm-tools/tree/main/vwsm). |
| Ansible lookup plugin | Reads secrets in a playbook. See [vaultwarden-sm-ansible](https://github.com/j551n-ncloud/vaultwarden-sm-ansible). |
| Connected secrets | You can connect a secret to one value of a vault entry. The two values then stay the same, in both directions. |
| Certificates | The web vault and `vwsm` show when a certificate in a secret expires. |
| Event log | If the event log is on, the server records who read or changed a secret. |
| Web vault pages | The pages are in a second repository, [vaultwarden-web](https://github.com/j551n-ncloud/vaultwarden-web). |

The Secrets Manager is an implementation of our own. It does not contain code from the commercial modules of Bitwarden.
This fork does not support the official `bws` tool of Bitwarden. Use `vwsm`.

## Switch on the Secrets Manager

The Secrets Manager is off for a new organization.
Only an Owner can switch it on or off, for one organization at a time.
There is no server setting for it.

1. Sign in to the web vault as an Owner of the organization.
2. Open "Secrets Manager".
3. Click the button that switches it on.

To switch it on with `vwsm`, run `vwsm admin enable <org>`.
To switch it off with `vwsm`, run `vwsm admin disable <org>`.

CAUTION: The released image of this fork does not know the switch.
On that image, the Secrets Manager is on for every organization, also for one that an Owner switched off.
Before you go back to that image, revoke the access tokens of each organization that is off.
To do this, switch the organization on, revoke the tokens, and switch it off again.

CAUTION: When it is off, the machine accounts of the organization cannot sign in or read secrets.

While it is off, all other paths of the Secrets Manager answer 404 for the organization.
The server deletes nothing.
All data is available again after an Owner switches it on.

An update needs no step.
At each start, the server switches it on for an organization that has a project, secret or machine account.
This applies only while no Owner made a decision for that organization.

## Versions

| Part | Base |
|---|---|
| Server | Vaultwarden 1.38.0 |
| Web vault | vw_web_builds v2026.11.5 |

The branch `secrets-manager` contains the changes. Its base is the official version.

## Limits

- The Secrets Manager operates with SQLite, MySQL 8.4, MariaDB 11.8 and PostgreSQL 17.
- Do not use `binlog_format=STATEMENT` on MySQL or MariaDB. The Secrets Manager then cannot save changes.
- Do not use Galera, read replicas or a connection proxy in transaction mode. These setups are not tested.
- The database can be busy for more than 5 seconds. A change then fails, and nothing is saved. Try again.
- You cannot move the Secrets Manager data from SQLite to a different database.
- CAUTION: Make a backup of your database before an update. Use the backup tool of your database.
- Only Owners and Admins of an organization manage the Secrets Manager. Other members and groups get access per project.
- An access token contains the key of the organization. Use a separate organization for machines.
- No independent expert has examined the security of the code.

## Where to start

| Task | Guide |
|---|---|
| Test, build, install and update | [vaultwarden-sm-tools, release](https://github.com/j551n-ncloud/vaultwarden-sm-tools/blob/main/release/README.md) |
| Use secrets on a machine | [vaultwarden-sm-tools, vwsm](https://github.com/j551n-ncloud/vaultwarden-sm-tools/blob/main/vwsm/README.md) |
| Use secrets in Ansible | [vaultwarden-sm-ansible](https://github.com/j551n-ncloud/vaultwarden-sm-ansible) |
| Run the browser tests | [vaultwarden-sm-tools, web-vault-tests](https://github.com/j551n-ncloud/vaultwarden-sm-tools/blob/main/web-vault-tests/README.md) |

For all other topics, see the [documentation of Vaultwarden](https://github.com/dani-garcia/vaultwarden/wiki).

## License

The server has the same license as Vaultwarden, the AGPL-3.0. See [LICENSE.txt](LICENSE.txt).
The tools are in their own repositories and have the license GPL-3.0.

Vaultwarden is the work of Daniel García and the Vaultwarden contributors.
Bitwarden is a trademark of Bitwarden, Inc.
