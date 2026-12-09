# Getting help and support plans

## Before you ask

1. Check the [Troubleshooting](troubleshooting.md) page and the [FAQ](faq.md).
2. Run `pqswitch check` and keep its output.

## Where to ask

| What | Where |
|---|---|
| A bug (something doesn't work as documented) | GitHub Issues, "Bug report" form |
| A question about using pq-switch | GitHub Issues, "Question" form, or email for paid plans |
| A security vulnerability | **Email only**, never a public issue. See [SECURITY.md](../../SECURITY.md) |
| Billing, invoices, plans | Email |

Support email: **prateekkokhshrestha@gmail.com**

Please include: your plan and invoice number (if any), operating system, the output of `pqswitch check`, the exact command you ran, and the full error message. **Never send private keys.** Public keys, CSRs and certificates are fine.

## Support plans

All prices are in US dollars. Hours are Nepal time (UTC+5:45), Sunday to Friday, 10:00 to 18:00.

| | Community | Standard | Priority | Migration assist |
|---|---|---|---|---|
| Price | Free | $49 / month | $199 / month | $299 one-time per environment |
| Channel | GitHub Issues | Email + Issues | Email + Issues + scheduled video call | Email + video calls |
| First response | Best effort | 2 business days | 1 business day | Agreed start date |
| Included | Bug fixes in the next release | Usage and setup questions | Up to 4 hours of hands-on help per month, configuration review | We plan and walk you through switching one environment (keys, nginx/Apache, rollback plan) |
| Security fixes | Yes | Early notice | Early notice | 30 days of Standard support after |

Annual Standard and Priority plans get two months free (pay for 10).

Response times are targets, not guarantees, and cover answering your request, not fixing every problem within that time. We do not log in to your production systems; we guide you while you run the commands.

## How to buy

1. Email prateekkokhshrestha@gmail.com with your name or company, the plan, and the billing period.
2. We reply with an invoice that has an invoice number.
3. Pay using one of the methods on the invoice:

   **Xoom (PayPal) to eSewa, Nepal**
   - At [xoom.com](https://www.xoom.com), send to **Nepal**, delivery method **Mobile wallet → eSewa**.
   - Recipient name and eSewa ID (mobile number): shown on your invoice.
   - Amount: the invoice total. You pay Xoom's fee on top, so the invoice amount arrives in full.
   - After sending, email us the Xoom transaction number and your invoice number.

   **Bank transfer**
   - For payments above about $150, or if your company can't use Xoom, ask us for bank transfer details when you request the invoice.

4. We confirm receipt, usually within one business day, and email you your **licence file** (`pqswitch-license-....txt`) and support details.
5. Install the licence on each machine where you run `pqswitch migrate`:

   ```sh
   pqswitch license install pqswitch-license-INV-2026-001.txt          # for your user
   sudo pqswitch license install pqswitch-license-INV-2026-001.txt --system   # for root / sudo, in /etc/pqswitch
   pqswitch license status
   ```

## What the licence unlocks

Without a licence everything works except writing the new keys: `check`, `scan`, `migrate --dry-run`, `rollback`, `keygen`, `seal`, `open`, `sign` and `verify` are free. `migrate` itself needs a valid licence. `rollback` never needs one, so you can always undo.

The licence is a small text file signed with our ML-DSA-65 key. pqswitch checks the signature and the expiry date offline; it never contacts a server. When it expires, `migrate` stops working until you install a renewed licence; keys you already migrated keep working.

Refunds: if you cancel within 14 days and haven't used any support, we refund in full. Monthly plans can be cancelled at any time and run to the end of the paid month.
