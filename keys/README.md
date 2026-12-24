# Signing Keys

Place your `signify` / `usign` **public** key file here as `usign.pub` (1 to 4 concatenated 2-line public keys) and store the active **private** key as the GitHub repository secret `ROUTER_SIGN_KEY`.

**Never commit `*.sec` files.** (Ignored by `.gitignore`.)

Generate a keypair offline with matching basenames outside the repository:

```sh
signify -G -n -c "router-2026-12" -p /tmp/router.pub -s /tmp/router.sec
# Debian/Ubuntu: signify-openbsd -G -n -c "router-2026-12" -p /tmp/router.pub -s /tmp/router.sec
cp /tmp/router.pub keys/usign.pub
```

Upload `/tmp/router.sec` to the GitHub repository secret `ROUTER_SIGN_KEY` and delete `/tmp/router.sec` (`shred -u /tmp/router.sec || rm -f /tmp/router.sec`).

See the root [README.md](../README.md) for the zero-touch key rotation procedure.
