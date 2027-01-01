# Vaultwarden with a Secrets Manager

This repository is an unofficial fork of [Vaultwarden](https://github.com/dani-garcia/vaultwarden).
It adds a Secrets Manager: a place for the secrets that programs use, for example API keys and database passwords.

WARNING: This is a hobby project and a proof of concept.
No independent expert has examined the security of the code.
Do not use it for real passwords or real secrets.

This project is not associated with Vaultwarden, Bitwarden or Bitwarden, Inc.
One person maintains it. It is not from the Vaultwarden team or the Bitwarden team.

## Questions and problems

Do not send questions or problems about this fork to Vaultwarden or Bitwarden.
Do not use their issue trackers, forums or chats for this fork.

| Topic | Where |
|---|---|
| A question or an error | [Issues of vaultwarden-sm-tools](https://github.com/j551n-ncloud/vaultwarden-sm-tools/issues) |
| A security problem | [SECURITY.md](SECURITY.md) |

## What the fork adds

| Part | Description |
|---|---|
| Projects and secrets | An Owner or Admin of an organization keeps secrets in projects. The clients encrypt all names and values. The server cannot read them. |
| Machine accounts | A program gets an access token. The token can read or write the projects that you select. |
| `vwsm` | A command line tool for machines, CI jobs and AI agents. See [vaultwarden-sm-tools](https://github.com/j551n-ncloud/vaultwarden-sm-tools/tree/main/vwsm). |
| Ansible lookup plugin | Reads secrets in a playbook. See [vaultwarden-sm-ansible](https://github.com/j551n-ncloud/vaultwarden-sm-ansible). |
| Connected secrets | You can connect a secret to one value of a vault entry. The two stay in step, with limits. See [Connected secrets](#connected-secrets). |
| Certificates | The web vault and `vwsm` show when a certificate in a secret expires. |
| Event log | The event log is off by default. If it is on, the server records who read or changed a secret. |
| Web vault pages | The pages are in a second repository, [vaultwarden-web](https://github.com/j551n-ncloud/vaultwarden-web). |

The Secrets Manager parts are the code of this fork.
The web vault is the open source client of Bitwarden. `vwsm` uses the open source (GPL) crypto crates of Bitwarden.
Nothing comes from the commercially licensed modules of Bitwarden.
This fork does not support the official `bws` tool of Bitwarden. Use `vwsm`.

## Connected secrets

These rules apply to `vwsm` and to the Ansible plugin:

| Change | Result |
|---|---|
| The password, username, notes or private key of an entry of the organization changes. | A machine gets the new value immediately. The entry must not be in the trash. |
| A custom field changes. | A machine gets the new value only after an Owner or Admin opened the web vault. |
| An entry in a personal vault changes. | A machine gets the new value only after the web vault updated the secret. |
| A machine changes a secret. | It can change only the password of the entry. This needs a switch that is off by default, and more conditions. |

There are more cases in which the two values do not stay in step.
See [vwsm, Connected secrets](https://github.com/j551n-ncloud/vaultwarden-sm-tools/blob/main/vwsm/README.md#connected-secrets).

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
| Test, build, install and update | [vaultwarden-sm-tools, release](https://github.com/j551n-ncloud/vaultwarden-sm-tools/blob/main/release/README.md) |
| Use secrets on a machine | [vaultwarden-sm-tools, vwsm](https://github.com/j551n-ncloud/vaultwarden-sm-tools/blob/main/vwsm/README.md) |
| Use secrets in Ansible | [vaultwarden-sm-ansible](https://github.com/j551n-ncloud/vaultwarden-sm-ansible) |
| Run the browser tests | [vaultwarden-sm-tools, web-vault-tests](https://github.com/j551n-ncloud/vaultwarden-sm-tools/blob/main/web-vault-tests/README.md) |

For topics about the password vault, you can read the [documentation of Vaultwarden](https://github.com/dani-garcia/vaultwarden/wiki).
Its install steps install the official image. The official image has no Secrets Manager.

These documents come from Vaultwarden and do not describe the Secrets Manager:
`THREAT_MODEL.md`, `docker/README.md` and `playwright/README.md`.

## License

The server has the same license as Vaultwarden, the AGPL-3.0. See [LICENSE.txt](LICENSE.txt).
The tools are in their own repositories and have the license GPL-3.0.

Vaultwarden is the work of Daniel García and the Vaultwarden contributors.
Bitwarden is a trademark of Bitwarden, Inc.
