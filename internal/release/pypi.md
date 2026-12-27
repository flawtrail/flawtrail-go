# The Flawtrail command line tool

[Flawtrail](https://flawtrail.com) is an open source platform for pentest reporting. This is its
command line tool: run your tools with an activity log, hand in findings and proof, and answer
"was that you?" when a customer calls.

```sh
pipx install flawtrail-cli     # or: uv tool install flawtrail-cli
```

The command is called `flawtrail`:

```sh
flawtrail login https://pentest.example.com   # opens your browser: press Allow
flawtrail use PT-26-014                       # the engagement for this folder
flawtrail run -- nmap -sV app.example         # runs as always, and is in the activity log
flawtrail new finding.md                      # hands in a finding
```

You need Flawtrail 0.1.0-beta.12 or newer. The tool talks only to the Flawtrail you give it. There
is no telemetry and no check for updates.

- [Everything it can do](https://github.com/flawtrail/flawtrail-go#readme)
- [What changed](https://github.com/flawtrail/flawtrail-go/blob/main/CHANGELOG.md)
- [Found a security hole?](https://github.com/flawtrail/flawtrail-go/blob/main/SECURITY.md)

It is one program for Windows, macOS and Linux, written in Go. To use Flawtrail from your own Python
code, take the library instead: [`flawtrail`](https://github.com/flawtrail/flawtrail-python).
