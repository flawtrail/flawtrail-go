# Changelog

What changes for people who use the library or the command line. Versions follow
[semantic versioning](https://semver.org); until 1.0, a new minor version can need something
from you, and says so here.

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
