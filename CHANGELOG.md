# Changelog

What changes for people who use the library or the command line. Versions follow
[semantic versioning](https://semver.org); until 1.0, a new minor version can need something
from you, and says so here.

## 0.3.1

- What a server answers can't steer the terminal in three more places.

## 0.3.0

Report themes, for Flawtrail 0.1.0-beta.19 and a key with *Make and edit report themes*:

- **`flawtrail theme pull`** gets a theme as files, **`push`** sends what you changed as a draft that a
  person publishes, **`check`** says what is wrong by file and line, and **`list`** shows what there is.
  Neither side writes over what somebody else changed.
- `flawtrail theme init`, `dev`, `render` and `pack` hand over to `flawtrail-theme`, if you have it:
  `npm install -g @flawtrail/theme-kit`.
- The library has the same: `Themes`, `Theme`, `CreateTheme`, `UpdateTheme`, `CheckTheme`, `ThemeAsset`,
  `ThemeExport`, `ThemePreview` and `ThemeReference`, and `UploadForTheme` for pictures and fonts.
- The library knows what a section of a report is, whatever it is called: `Role` in `Section`,
  `SectionText` and `NewSection`.

Fixed:

- **`flawtrail import` takes scans of more than 1 MB**, up to the 25 MB it always promised. It didn't
  say how much it was going to send, and Flawtrail stops at 1 MB then: "The request is too large."
- A file in the library's `Upload` or `ImportScan` is read before it is sent. It can be sent a second
  time when the server was busy, whatever kind of reader it comes from, and arrives whole.

## 0.2.0

New commands, for a whole day of testing. `leads`, `changes`, `edit` and `evidence remove` need
Flawtrail 0.1.0-beta.15, `comment` and `--team-note` 0.1.0-beta.13.

- **`flawtrail scope`** says what you may test, and for an address whether it is in scope, out of
  scope or on neither list.
- **`flawtrail changes`** says what others did since you last looked: comments, what triage decided,
  leads and the scope.
- **`flawtrail leads`** is the team's list of what is worth a look, with `add`, `done` and `open`.
- **`flawtrail edit`** corrects a finding, such as yours while it waits in triage. It never writes
  over somebody else's text without asking.
- **`flawtrail comment`** and `flawtrail new --team-note` are for what only the team should read, and
  `flawtrail evidence remove` takes away proof that you added.
- **`flawtrail inbox`** reports something that belongs to no engagement of yours.
- **`flawtrail log outcome`** says later what came of something in the log.

Changed:

- **`flawtrail run` says in one line what it logged**, with the id of the entry, also without a
  terminal, where it said nothing before. `--quiet` leaves it out.
- `flawtrail run -- sh -c "…"` has the tool and the targets from inside the quotes in the log, and
  finds links in `python -c "…"`.
- `flawtrail run --finding F-09` stops before it runs anything when there is no such finding. Before,
  the entry waited on your computer and could never be sent.
- A password or token in JSON is also taken out where its quotes are written as `\"`, as they are in
  a command on Windows: `curl -d "{\"password\":\"…\"}"`.
- `[removed]` in the place of a secret isn't taken for one any more.
- `flawtrail log at` refuses a time that is still to come. Just after midnight, `23:58` was today, and
  the answer that nobody had logged anything.
- `flawtrail status` says which engagement a command is about and who chose it, and what the key may
  do. With somebody's own API key it says that what it sends is theirs, and not that it waits in
  triage. `flawtrail finding` has the comments, what is still empty and what you can change.
- A long scope is shown in full. The targets after the first hundred were left out.

The library has the calls that Flawtrail got since: leads, changes, correcting and commenting on
findings, evidence, the text of the report, new engagements and withdrawing a request.

## 0.1.0

The first version. It needs Flawtrail 0.1.0-beta.12 or newer, which has the activity log and
signing in over the REST API.

- **The command line tool `flawtrail`**, one file for Windows, macOS and Linux. Sign in with your
  browser, hand in findings, proof and scans, and read what is there.
- **`flawtrail run`** runs a command as if you had typed it, and writes it in the activity log,
  without its passwords and tokens. Without a network the entry waits on your computer.
- **`flawtrail log at`** answers "was that you?".
- **Install it** with `pipx install flawtrail-cli`, with uv or Go, or download the file.
- **The library**, with all of the REST API, and signing in as a package of its own.
