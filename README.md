# respaldo

<p align="center">
  <img src=".github/assets/banner.webp" alt="respaldo: a panda puts a printed key into a metal box" width="880">
</p>

<p align="center">
  <a href="https://github.com/elpasaporte/respaldo/actions/workflows/ci.yaml"><img src="https://img.shields.io/github/actions/workflow/status/elpasaporte/respaldo/ci.yaml?branch=main&style=flat-square&label=ci" alt="ci"></a>
  <a href="https://github.com/elpasaporte/respaldo/blob/main/go.mod"><img src="https://img.shields.io/github/go-mod/go-version/elpasaporte/respaldo?style=flat-square&color=0891b2" alt="go"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6366f1?style=flat-square" alt="license"></a>
  <a href="https://elpasaporte.github.io"><img src="https://img.shields.io/badge/part_of-El_Pasaporte-312e81?style=flat-square" alt="El Pasaporte"></a>
</p>

*Respaldo* is Spanish for "backup". respaldo prints a recovery kit for the GPG key of your [gopass](https://www.gopass.pw/) password store, so you can open the store again after you lose every device.

- 📄 **On paper**: no battery, no account, no cloud.
- 🔳 **QR codes, and text** you can type if a code doesn't scan.
- ✅ **Checked before it's printed**: respaldo rebuilds the key from the kit first.
- 📝 **With instructions**, step by step, on the paper itself.

It is part of [El Pasaporte](https://github.com/elpasaporte), a family of tools around one [gopass](https://www.gopass.pw/) password store.

> [!CAUTION]
> **The kit is as sensitive as the key itself.** Print it, keep the paper offline in a safe place, and delete the PDF. Never store the PDF in a cloud drive, a mailbox, a chat or a backup that syncs. The kit keeps the key protected by its passphrase, as gpg exports it, but a key without a passphrase is fully readable from the paper; respaldo warns you when that is the case.

## 📦 Install

```bash
go install github.com/elpasaporte/respaldo/cmd/respaldo@latest
```

respaldo needs `gpg` to make a kit, and nothing else to restore one.

> [!NOTE]
> respaldo has no release yet, so you install it from source. `brew install elpasaporte/tap/respaldo` comes with the first release.

## 🖨️ Make a kit

```bash
respaldo kit
```

respaldo reads the store at `$PASSWORD_STORE_DIR`, else `~/.local/share/gopass/stores/root`, picks the first root recipient that has a secret key in your keyring, and writes `respaldo-<key id>.pdf`. `--store`, `--key` and `--out` choose otherwise. It reads the key with `gpg --export-secret-keys`: gpg-agent asks for the passphrase through its pinentry, and respaldo never sees it. Before it writes the PDF, respaldo rebuilds the key from the kit's own data and checks that it matches.

## 🔓 Restore a key

1. Scan the QR codes with any QR reader into a text file, one code per line, in any order. If a code does not scan, type the numbered paper-key lines into the same file instead.

2. Make the key from that file, and give it to gpg:

   ```bash
   respaldo restore --in scanned.txt --out secret.asc
   gpg --import secret.asc
   ```

3. Delete `scanned.txt` and `secret.asc`.

The public key comes from the `P` codes; without them, pass `--public` with the public key from the store's `.public-keys` folder or a key server. The paper-key lines follow paperkey's documented format, so the `paperkey` program is meant to read them too; that is not yet checked against the program itself.

## 📄 What is on the kit

- The secret parts of the key in [paperkey](https://www.jabberwocky.com/software/paperkey/)'s format: numbered base16 lines, each with a CRC-24, so a typing mistake names its line. The public parts are left out, because anyone can get them again; this keeps the paper short.
- The same data as QR codes (`S` codes), and the minimal public key as QR codes (`P` codes), so the kit restores with nothing else. Each code carries its place in the set and a checksum of the whole set, so codes can be scanned in any order and a missing or foreign code is found before restoring.
- The store's recipients (every `.gpg-id`) and its git remotes. A password in a remote URL is taken out.
- A restore procedure, step by step.

## 🛠️ Development

```bash
just ci    # golangci-lint, tests with the race detector, go mod tidy, build, goreleaser check
```

[docs/release.md](docs/release.md) says how to release.

The tests make throwaway keys with go-crypto, and in a temporary `GNUPGHOME` with gpg; no test reads a real key or store. The gpg end-to-end test and the `zbarimg` scan test are skipped when those tools are missing.

## License

[MIT](LICENSE). The illustration in the banner was made with an image model.
