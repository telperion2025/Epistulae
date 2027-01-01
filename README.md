# Epistulae

A fast, native Mac email client in the spirit of classic Eudora, written in
Free Pascal, for Gmail and Proton Mail.

So far there is a command-line tool that signs in, lists mailboxes and prints
messages. It changes nothing in the mailboxes it reads.

## Building on a Mac

```sh
brew install fpc openssl@3
./build.sh
build/epistulae help
```

## Gmail

Turn on 2-Step Verification, make an app password at
<https://myaccount.google.com/apppasswords>, and then:

```sh
build/epistulae add gmail you@gmail.com
build/epistulae list gmail
build/epistulae show gmail
```

Work and school accounts do not work yet, because Google gives them no app
passwords.

## Proton

Proton Mail Bridge must be running, which needs a paid plan. Bridge shows a
port and a password for the account.

```sh
build/epistulae add proton you@proton.me --port 1143
build/epistulae list proton
```

The first time, the tool shows the fingerprint of Bridge's certificate and asks
whether to trust it. After that it accepts no other.

## Where things are kept

Passwords are in the Mac Keychain and nowhere else. After the tool has been
rebuilt, the Mac may ask whether it may still use them. The list of accounts is
in `~/Library/Application Support/Epistulae/accounts.ini`.

## Layout

- `src/engine`: connections, IMAP, reading messages. No Mac code.
- `src/platform`: what differs between systems, such as the Keychain.
- `src/cli`: the command-line tool.
- `tests`: run with `./test.sh`, against a stand-in mail server.

## Licence

Copyright (c) 2026 Andrew Christison, under the MIT licence: see [LICENSE](LICENSE).
