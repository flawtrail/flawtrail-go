# Contributing

Thank you for helping. Send a bug or a small fix right away. For something new, open an issue
first, so that nobody builds what doesn't fit. A security hole goes another way: see
[SECURITY.md](SECURITY.md).

You need [Go](https://go.dev/dl/), and nothing else.

```sh
go test ./...
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

The tests talk to a Flawtrail made up in `internal/fake`, and don't touch your password store.

## Against a real Flawtrail

Some tests write in a real one. Take an installation with example data
([how to get one](https://github.com/flawtrail/flawtrail/blob/main/docs/DEMO.md)), never one that
is in use. Make an agent there, put it on the team of an engagement that is active, and:

```sh
export FLAWTRAIL_TEST_URL=http://localhost:3000
export FLAWTRAIL_TEST_TOKEN=…            # of that agent
export FLAWTRAIL_TEST_ENGAGEMENT=PT-26-014
go test -count=1 -run Live ./...
```

## When the API gets something new

`openapi/openapi.json` is a copy of what Flawtrail says about its API. Fetch it again with the
API key of an agent, and the tests say which calls and fields are missing here:

```sh
FLAWTRAIL_TOKEN=… go run ./internal/openapi http://localhost:3000
go test .
```

`go generate` does the same, with the address in `FLAWTRAIL_URL`.

The patterns in `secrets/` are those of Flawtrail (`packages/core/src/secrets.ts`), so that every
tool hides the same. Change them there first.

## How things are written

- Short, plain English that speaks to the reader. An error says what went wrong and what to do.
- Invented names in examples, such as Brinefox and `app.example`.
- A dependency has to earn its place: well kept, with a licence that fits, and saving real work.

## A release

1. Set `Version` in `flawtrail.go`, and give the changes a heading with that version in
   `CHANGELOG.md`.
2. Wait until the checks on `main` are green: only they try a Mac. Then push a tag, such as
   `v0.1.0`. The workflow *Release* runs the checks, builds the files on two
   systems, compares them, says where they were built, and makes a draft of the release. The tool
   also goes to PyPI, as `flawtrail-cli`. A version there can't be changed or sent again.
3. Read the draft and publish it.

`go run ./internal/release` makes the same files on your computer, in `dist/`. To try the one for
PyPI: `pipx upgrade-shared`, and then
`pipx install flawtrail-cli --pip-args="--no-index --find-links dist"`.

Before the first time, whoever owns the project does this once:

1. On PyPI, under *Your projects, Publishing*, add a pending publisher: project `flawtrail-cli`,
   owner `flawtrail`, repository `flawtrail-go`, workflow `release.yml`, environment `pypi`.
2. On GitHub, make the environment `pypi`, and let only tags `v*` use it.
3. Set the variable `PYPI_READY` to `true`. Until then a tag sends nothing to PyPI.
