# Dwarpal: step-by-step guide

You need Linux and Python 3.9 or newer. There is nothing else to install.

| You have | Do this |
| --- | --- |
| Linux | Open Terminal and start at step 1 |
| Windows | Open PowerShell as administrator, run `wsl --install`, restart, open Ubuntu, then start at step 1. This runs Linux inside Windows, so it is good for scanning and trying Dwarpal. It does not protect Windows itself |
| Only a phone or a browser | On the GitHub page choose Code, then Codespaces, then Create codespace. A Linux terminal opens in the browser. Skip to step 2 |

## 1. Get it

```
git clone https://github.com/vaibhavjoshi00110-bit/dwarpal
cd dwarpal
```

If `git` is missing, run `sudo apt install git` first.

## 2. Check that it starts

```
python3 dwarpal.pyz --version
```

It prints a number such as `0.3.1`.

## 3. Catch the fake PDF

```
python3 dwarpal.pyz scan examples/Meeting_Notice.pdf.desktop --outside
```

It prints `BLOCK 100` and the reasons. The example is harmless.
Add `--hindi` to read the reasons in Hindi.

## 4. Scan your own files

```
python3 dwarpal.pyz scan ~/Downloads --outside
```

| Answer | Meaning | What to do |
| --- | --- | --- |
| ALLOW | Nothing found | Open it if you were expecting it |
| REVIEW | Doubtful | Ask the sender before you open it |
| BLOCK | Dangerous | Do not open it |

To save a report you can open in a browser:

```
python3 dwarpal.pyz scan ~/Downloads --outside --html report.html
```

## 5. Turn on live protection

```
python3 dwarpal.pyz setup
```

Dwarpal now watches Downloads and Desktop, and starts again at every login.
To check that it is running:

```
systemctl --user status dwarpal
```

If your system has no systemd, or the service does not start, keep this running in
a terminal instead. Ctrl+C stops it.

```
python3 dwarpal.pyz watch
```

To see it work, copy the example into Downloads. It disappears within a few seconds
and a warning appears.

```
cp examples/Meeting_Notice.pdf.desktop ~/Downloads/
```

## 6. See or bring back a stopped file

```
python3 dwarpal.pyz held
python3 dwarpal.pyz restore ID
```

Replace `ID` with the long number that `held` shows. Bring a file back only if you
are sure it is safe.

## 7. Check what starts by itself

```
python3 dwarpal.pyz audit
```

`0 shown` means nothing doubtful was found.

## 8. Move files from a USB drive safely

Make the secret key once. It seals the log, so keep it private.

```
head -c 32 /dev/urandom > ~/dwarpal.key
chmod 600 ~/dwarpal.key
```

Then copy through the gate. Replace `/media/usb` with your drive's folder.

```
python3 dwarpal.pyz gate /media/usb ~/clean --held ~/usb-held --log ~/transfer.jsonl --key ~/dwarpal.key
python3 dwarpal.pyz verify-log ~/transfer.jsonl --key ~/dwarpal.key
```

Safe documents arrive in `~/clean`. The rest wait in `~/usb-held`.

## 9. Turn it off

```
python3 dwarpal.pyz setup --remove
```

## If something goes wrong

| You see | Do this |
| --- | --- |
| `python3: command not found` | `sudo apt install python3` |
| `can't open file 'dwarpal.pyz'` | You are in the wrong folder. Run `cd dwarpal` |
| `Installed, but the service did not start` | Use `python3 dwarpal.pyz watch` from step 5 |
| A good file was stopped | Use step 6 to bring it back |

Dwarpal is an extra check. Keep your system updated and keep your usual protection on.
