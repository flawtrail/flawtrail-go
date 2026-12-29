<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/banner-dark.png">
  <img src=".github/banner-light.png" alt="Flawtrail for Go and the terminal, with a command that says whether you were working at a certain time">
</picture>

# Flawtrail for Go and the terminal

[Flawtrail](https://github.com/flawtrail/flawtrail) is an open source platform for pentest
reporting. Here are two ways to work with it:

- **`flawtrail`**, a command line tool. Run your tools with an activity log, submit findings and
  proof, and answer "was that you?" when a customer calls. People use it, and so can an AI agent.
- **A Go library** for its REST API, for tools of your own.

Both talk only to the Flawtrail you give them. There is no telemetry and no check for updates.

- [The first minute](#the-first-minute)
- [Install it](#install-it)
- [All commands](#all-commands)
- [The activity log](#the-activity-log)
- [Submit findings](#submit-findings)
- [A day of testing](#a-day-of-testing)
- [What is stored where](#what-is-stored-where)
- [In CI and scripts](#in-ci-and-scripts)
- [The library](#the-library)

## The first minute

```sh
flawtrail login https://pentest.example.com   # opens your browser: press Allow
flawtrail use PT-26-014                       # the engagement for this folder
flawtrail run -- nmap -sV app.example         # runs as always, and is in the activity log
flawtrail new finding.md                      # submits a finding
```

You need Flawtrail 0.1.0-beta.12 or newer, and for `leads`, `changes`, `edit` and
`evidence remove` 0.1.0-beta.15. An administrator first allows the tool for everybody, under
*Settings → Agents and API keys → Connected apps*.

## Install it

It is one file and needs nothing else. Take the way that suits you:

```sh
pipx install flawtrail-cli
uv tool install flawtrail-cli
go install github.com/flawtrail/flawtrail-go/cmd/flawtrail@latest
```

Or download the file for your system from the
[releases](https://github.com/flawtrail/flawtrail-go/releases), and put `flawtrail` in a folder that
is in your `PATH`. To check a download, compare it with `SHA256SUMS`, and ask GitHub where it was built:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify flawtrail_0.3.0_linux_amd64.tar.gz --repo flawtrail/flawtrail-go
```

The files aren't signed for Windows or macOS, so those may ask before they start it the first time.
You can also build the same files yourself, byte for byte: `go run ./internal/release` on the
commit of the release.

For completion with the Tab key, add the line for your shell to its settings:

| Shell | File | Line |
|---|---|---|
| bash | `~/.bashrc` | `source <(flawtrail completion bash)` |
| zsh | `~/.zshrc`, after `compinit` | `source <(flawtrail completion zsh)` |
| fish | `~/.config/fish/config.fish` | `flawtrail completion fish \| source` |
| PowerShell | the file in `$PROFILE` | `flawtrail completion powershell \| Out-String \| Invoke-Expression` |

## All commands

| Command | What it does |
|---|---|
| `flawtrail login [address]` | Signs you in with your browser. `--no-browser` prints the address to open, also for a browser on another computer. `--direct` asks for *Write in my name*, `--read-only` for no more than reading |
| `flawtrail logout` | Ends the connection, here and at the server |
| `flawtrail status` | Who you are, where, what you reach, and which engagement a command is about |
| `flawtrail engagements` | Your engagements. `--all` also shows those that are over |
| `flawtrail use <code>` | Chooses the engagement for this folder |
| `flawtrail scope [addresses…]` | What you may test, and whether an address is part of it |
| `flawtrail changes` | What others did since you last looked |
| `flawtrail leads` | What is worth a look, for the whole team. `leads add`, `leads done` and `leads open` change the list |
| `flawtrail note <text>` | Writes in the engagement's journal |
| `flawtrail import <files…>` | Sends what a scanner found |
| `flawtrail findings` | The findings of the engagement. Narrow it with `--state` and `--severity` |
| `flawtrail finding <id>` | One finding, such as `F-03`, with its comments and what you can change |
| `flawtrail new [file.md]` | Submits a finding: from a file, from flags, or written in your editor |
| `flawtrail edit <finding> [file.md]` | Corrects a finding, such as yours while it waits in triage |
| `flawtrail evidence add <finding> <files…>` | Adds proof to a finding. `evidence remove` takes yours away |
| `flawtrail comment <finding> <text>` | Says something about a finding that only the team reads |
| `flawtrail inbox add [file.md]` | Reports something that belongs to no engagement of yours. `inbox` lists what came of it |
| `flawtrail run -- <command>` | Runs a command, and writes it in the activity log |
| `flawtrail log` | Reads and searches the activity log |
| `flawtrail log add` | Writes an entry yourself |
| `flawtrail log end <entry>` | Says that something has ended |
| `flawtrail log outcome <entry> <text>` | Says what came of it |
| `flawtrail log link <entry> <finding>` | Says which finding came of it |
| `flawtrail log at <time>` | Was that us? |
| `flawtrail sync` | Sends the entries that had to wait |
| `flawtrail theme` | Report themes as files: `list`, `pull`, `push` and `check`. [More about it](#report-themes) |
| `flawtrail completion <shell>` | Prints the completions for your shell |

Each has examples in its help: `flawtrail run --help`. These work with all of them:

- `--json` prints JSON.
- `--engagement` says which engagement, instead of the one of the folder.
- `--server` says which server, when you sign in to several. Give one a name when you sign in:
  `flawtrail login https://lab.example.com --server lab`.

What you send waits in triage until a person has read it, like everything from a tool. If you sign
in with `--direct` and tick *Write in my name* on the page, findings are your drafts at once.

If your Flawtrail has a certificate of your own authority, add that with `--ca-file`. The check
itself can't be turned off.

## The activity log

```sh
flawtrail run -- nmap -sV app.example
```

runs nmap as if you had typed it, with its colours, its questions, Ctrl C and its exit code. The log
gets when it started and ended, the command, the target when that is clear, and how it ended. What
the command writes stays with you, unless you add `--output`: then its last 10,000 letters go along.
What you did it for goes in `--description`. One line on the error output says what is in the log
then, and `--quiet` leaves it out:

```console
flawtrail: logged in PT-26-014: nmap, app.example. Exit code 0. Entry 6a2d966b-192b-4424-949d-06d2ce6e5f66
```

**Passwords and tokens are taken out** of the command first. `flawtrail help secrets` lists what is
recognised, and how to add patterns of your own. No list knows them all, so look once before you use
a tool with a new kind of secret:

```console
$ flawtrail run --dry-run -- curl -u admin:hunter2 https://app.example/admin
…
Command     curl -u admin:… https://app.example/admin
```

**Without a network** the command runs all the same. The entry waits on your computer and goes with
the next one that gets through, or with `flawtrail sync`.

**Something that goes on for longer**, such as a listener, is in the log after five seconds, still
without an end. When you know what came of something, say so, and link the finding:

```sh
flawtrail log outcome last "Only 22 and 443 are open"
flawtrail log link last F-03
```

**When a customer calls** about something they saw:

```sh
flawtrail log at "2027-02-09 14:05" --target 10.0.4.12 --around 15m
```

It says what the log has around that time, and never more: nothing in the log doesn't mean that it
wasn't you.

## Submit findings

A finding is a Markdown file, with properties at the top and a heading for each part:

````markdown
---
title: Any customer can read the orders of others
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
cwe: 639
affected:
  - GET /api/orders/{id}
---

## Description
The API checks **who** calls, but not whose order it is.

## Steps to reproduce
1. Sign in as a customer.
2. Ask for the order of somebody else.

## Recommendation
Check on the server whose order it is.

## Evidence

### The order of somebody else

![Order 7](order.png)

```http
GET /api/orders/7 HTTP/1.1
Host: app.example
```
````

`flawtrail new finding.md` sends it, with the picture and the request as proof. `--dry-run` shows
what would be sent. Proof keeps its secrets, because they can be the point of it. The tool only says
that it saw some, so look at the proof before you send it.

What only the team should read goes in `--team-note`. Until somebody accepts the finding you can
correct it, with flags or with the file:

```sh
flawtrail edit cmy5clg0u00am08ulyr5fbf9k --severity medium
```

`flawtrail import` takes what Burp Suite, Nessus, Nuclei and ZAP export, and any SARIF file:

```sh
nuclei -u https://app.example -jsonl | flawtrail import -
```

## A day of testing

```sh
flawtrail changes                             # what others did since you last looked
flawtrail scope https://app.example/admin     # in scope, out of scope, or on neither list
flawtrail run --description "Orders of others" -- curl -s https://app.example/api/orders/7
flawtrail leads add "/api/export takes any customer id. Not tried with two accounts."
flawtrail leads done cmy5clg0u00am08ulyr5fbf9k "It checks the owner: 403 for 20 ids of others"
```

`flawtrail scope` compares what is written and looks no name up. It stops nothing either:
`flawtrail run` doesn't look at the scope. An address on neither list is one to ask about.

## Report themes

A theme decides what reports look like. Here it is a folder of files, which you change with your own
editor and keep in Git, and which a build can check and send.

```sh
flawtrail theme list
flawtrail theme pull "Kelpie Pay"     # into the folder kelpie-pay
flawtrail theme check kelpie-pay      # what is wrong, by file, line and column
flawtrail theme push kelpie-pay       # sends it, as a draft
```

- **A person publishes it.** What you push is a draft, and no report changes before somebody publishes it
  in Flawtrail. They see who changed it and what is different on the pages, and can undo it.
- **Nobody's work is lost.** When somebody changed the theme since you pulled it, nothing is sent, and `pull`
  doesn't write over what you changed. `--force` does both.
- **A folder that was never pulled makes a new theme**, with the name in `theme.json`. `--new` does that with
  any folder, and `--theme "Kelpie Pay"` says which one to change.
- **Only the files of a theme are sent.** With anything else in the folder `push` stops. `README.md`,
  `CHANGELOG.md` and what starts with a dot stay with you.

You need the permission *Make and edit report themes*: tick it when you sign in, or give it to an API key.
Only somebody who manages themes can. This needs Flawtrail 0.1.0-beta.19.

`flawtrail theme init`, `dev`, `render` and `pack` start `flawtrail-theme`, a program of its own that lays out
reports on your computer, also without a Flawtrail: you see the pages while you write. It takes Node.js:

```sh
npm install -g @flawtrail/theme-kit
```

[Its guide](https://flawtrail.com/docs/theme-kit) has the rest.

## What is stored where

| What | Where |
|---|---|
| The keys from signing in | The password store of your computer: Credential Manager on Windows, Keychain on macOS, the Secret Service on Linux. Look for `flawtrail` |
| The addresses of your servers | `config.json` in the settings folder |
| Your own patterns for secrets, if you make that file | `patterns.txt` in the settings folder |
| Entries for the activity log that wait | The folder `kept` in the data folder, encrypted with a key in the password store |
| How far you read with `flawtrail changes` | `seen.json` in the data folder. There is nothing secret in it |
| Which engagement a folder belongs to | `.flawtrail` in that folder. There is nothing secret in it |
| Which report theme a folder has, and what it said when you pulled it | `.flawtrail-theme` in that folder. There is nothing secret in it |

| | Settings folder | Data folder |
|---|---|---|
| Windows | `%AppData%\flawtrail` | `%LocalAppData%\flawtrail` |
| macOS | `~/Library/Application Support/flawtrail` | the same |
| Linux | `~/.config/flawtrail` | `~/.local/state/flawtrail` |

`flawtrail help files` shows the paths on your computer.

A computer without a desktop often has no password store. Then the tool doesn't sign in, unless you
choose `--plain-file`: the keys go into a file that only you can read, but so can every program that
you start. Entries that wait aren't encrypted there either, and the tool says so.

## In CI and scripts

Use the API key of an agent instead of signing in. Make one in Flawtrail under *Settings → Agents and
API keys*, and put the agent on the team of the engagement.

```yaml
- run: nuclei -u https://staging.app.example -jsonl | flawtrail import -
  env:
    FLAWTRAIL_URL: https://pentest.example.com
    FLAWTRAIL_TOKEN: ${{ secrets.FLAWTRAIL_TOKEN }}
    FLAWTRAIL_ENGAGEMENT: PT-26-014
```

`flawtrail help environment` lists all variables. A script can go by how a command ends:

| Exit code | Meaning |
|---|---|
| 0 | It worked |
| 1 | Something went wrong |
| 2 | The command was written wrong, or something is missing in it |
| 3 | You aren't signed in, or the token doesn't work |
| 4 | You may not do that |
| 5 | It doesn't exist, or is out of your reach |
| 6 | The server can't be reached |
| 7 | Not now: too many calls, the engagement takes nothing any more, or somebody changed the theme |
| 10 | `log at`: maybe. `scope`: an address is on neither list |
| 11 | `log at`: nothing in the log then. `scope`: an address is out of scope |
| 130 | You stopped it with Ctrl C |

`flawtrail run` ends with what the command ended with, whether logging worked or not. When the
command can't be started that is 126, and 127 when there is no such command. Before the command
starts it can also end with 1, 2 or 3: then nothing was run.

## The library

```sh
go get github.com/flawtrail/flawtrail-go
```

```go
client, err := flawtrail.New("https://pentest.example.com", flawtrail.WithToken(os.Getenv("FLAWTRAIL_TOKEN")))
if err != nil {
	return err
}
engagements, err := client.Engagements(ctx, flawtrail.EngagementQuery{})
if err != nil {
	return err
}
for _, e := range engagements {
	fmt.Println(e.Code, e.Title)
}
```

There are more examples in the
[documentation](https://pkg.go.dev/github.com/flawtrail/flawtrail-go).

- It has everything under `/api/v1`, with types. The activity log is an iterator that fetches the
  next page when you get there, and files are sent as streams.
- An error is a `*flawtrail.Error`, with the status and what the server said, or a
  `*flawtrail.Unreachable` when no answer came.
- It tries again only when that can't do anything twice, and waits as long as the server asks.
- It never follows a redirect, and works over http only to your own computer.

| Package | What it is for |
|---|---|
| `flawtrail` | The REST API |
| `signin` | Lets somebody sign in with the browser, and keeps the keys fresh |
| `signin/keystore` | Keeps those keys in the password store of the computer |
| `secrets` | Finds passwords and tokens in a command, with the patterns of Flawtrail |

A tool that somebody works in should let them sign in, so that nobody copies a token:

```go
keys, err := signin.SignIn(ctx, signin.Config{Address: "https://pentest.example.com", App: "My scanner"})
```

Give the client a `signin.NewSource`, and it renews the keys when they end. Several processes can
share them. They take turns, because Flawtrail ends a connection when a spent key comes back.

## Help and licence

Found a bug? Open an issue. A vulnerability goes another way: see [SECURITY.md](SECURITY.md). To
build and test it, see [CONTRIBUTING.md](CONTRIBUTING.md).

MIT, see [LICENSE](LICENSE). Flawtrail itself has another licence.
