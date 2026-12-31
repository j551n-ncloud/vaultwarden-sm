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
| `vwsm` | A command line tool for machines, CI jobs and AI agents. See [tools/vwsm](tools/vwsm/README.md). |
| Ansible lookup plugin | Reads secrets in a playbook. See [tools/ansible](tools/ansible/README.md). |
| Connected secrets | You can connect a secret to one value of a vault entry. The two values then stay the same, in both directions. |
| Certificates | The web vault and `vwsm` show when a certificate in a secret expires. |
| Event log | If the event log is on, the server records who read or changed a secret. |
| Web vault pages | The pages are in a second repository, [vaultwarden-web](https://github.com/j551n-ncloud/vaultwarden-web). |

The Secrets Manager is an implementation of our own. It does not contain code from the commercial modules of Bitwarden.
This fork does not support the official `bws` tool of Bitwarden. Use `vwsm`.

## Versions

| Part | Base |
|---|---|
| Server | Vaultwarden 1.38.0 |
| Web vault | vw_web_builds v2026.11.5 |

The branch `secrets-manager` contains the changes. Its base is the official version.

## Limits

- The Secrets Manager operates only with SQLite. With MySQL or PostgreSQL, it is off. The password vault then operates as usual.
- Only Owners and Admins of an organization can use the Secrets Manager. Other members and groups have no access.
- An access token contains the key of the organization. Use a separate organization for machines.
- No independent expert has examined the security of the code.

## Where to start

| Task | Guide |
|---|---|
| Test, build, install and update | [tools/release/README.md](tools/release/README.md) |
| Use secrets on a machine | [tools/vwsm/README.md](tools/vwsm/README.md) |
| Use secrets in Ansible | [tools/ansible/README.md](tools/ansible/README.md) |
| Run the browser tests | [tools/web-vault-tests/README.md](tools/web-vault-tests/README.md) |

For all other topics, see the [documentation of Vaultwarden](https://github.com/dani-garcia/vaultwarden/wiki).

## License

The server has the same license as Vaultwarden, the AGPL-3.0. See [LICENSE.txt](LICENSE.txt).
The tool `vwsm` has the license GPL-3.0.

Vaultwarden is the work of Daniel García and the Vaultwarden contributors.
Bitwarden is a trademark of Bitwarden, Inc.
