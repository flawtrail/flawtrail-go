# Security

This library and tool handle the open weaknesses of the organisations that use Flawtrail,
and the keys to them. Reports about their own are very welcome.

## Reporting a vulnerability

**Please don't open a public issue.** They are handled together with those of Flawtrail
itself: on GitHub, go to the **Security** tab of
[flawtrail/flawtrail](https://github.com/flawtrail/flawtrail/security) and choose
**Report a vulnerability**. Only the maintainers see what you write there.

Say that it is about flawtrail-go, the version (`flawtrail --version`) and your system, what
an attacker needs, and steps that show it. Leave out real findings, names and tokens.

What happens then is in the
[security policy of Flawtrail](https://github.com/flawtrail/flawtrail/blob/main/SECURITY.md).

## What counts

We are especially interested in:

- keys that end up anywhere but in the password store, or go to another address than the
  one that was signed in to;
- a page, another program or another user on the computer that gets into signing in;
- a password that `flawtrail run` sends although `flawtrail help secrets` says that it is
  taken out;
- an answer from a server that makes the tool run something, write a file, or change what
  the terminal shows.

Known and not counted: a secret of a kind that `flawtrail help secrets` doesn't name, and
what somebody can do who already works as you on your computer.
