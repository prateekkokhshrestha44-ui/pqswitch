# Issuing licences (vendor only)

How to turn a payment into a working licence. Customers never need this page.

## One-time setup

On the Mac you sell from, with pqswitch installed:

```sh
cd ~/projects/pq-switch
scripts/license-vendor.sh init
git add license/vendor-pub.pem && git commit -m "Add licence signing public key" && git push
scripts/brew-install-local.sh      # rebuild so your own pqswitch checks licences too
```

`init` creates the signing key at `~/.pqswitch-vendor/vendor.key` (mode 600). **Back it up somewhere private** (an encrypted USB drive or password manager). Anyone with it can issue licences. If you lose it, every customer needs a new licence from a new key and a new build.

The public half, `license/vendor-pub.pem`, is built into every pqswitch binary. Builds without it don't check licences, so release builds must be made from a checkout that has it.

## For each payment

1. Check the eSewa app: the Xoom transfer has arrived and the amount matches the invoice. Match it to the invoice using the Xoom transaction number the client emailed.
2. Issue the licence:

   ```sh
   scripts/license-vendor.sh issue --id INV-2026-001 --licensee "Example Ltd" \
       --email ops@example.com --plan standard --months 1
   ```

   Plans: `standard` and `priority` (use `--months 1` or `--months 12`), `migration` (`--months 1`, which covers the 30 days of support). Use `--expires YYYY-MM-DD` for a specific date.
3. Email the client the `pqswitch-license-INV-....txt` file as an attachment, with the install commands from the [support page](../customer/support.md#how-to-buy).
4. Record it: invoice number, client, amount, Xoom number, date received, licence expiry. Keep these records for tax filing.

## Renewals

Issue a new licence with a new expiry, using the same or a new invoice number. The client installs it over the old one.

## Why payment can't unlock the software automatically

eSewa has no API that tells a program when money arrives in a personal wallet, and Xoom gives the receiver no notification feed. So you confirm the payment and run one command. The licence check itself is automatic and works offline.
