# Module 2 security controls

- P1: active Seller role is checked on the server. Searches are scoped to the
  session's seller ID and parcel details require ownership. Request-supplied
  seller IDs are never trusted.
- SQL injection: values use PDO prepared statements; sort columns use a fixed
  allow-list because SQL identifiers cannot be bound as parameters.
- XSS: recipient values and search input are encoded with `e()` when rendered.
  Validation is not a replacement for output encoding.
- CSRF: parcel registration checks the session token before writing anything.
- Tracking: random tracking IDs, format validation and a per-IP lookup limit
  make guessing harder. Public tracking excludes recipient fields and notes.
- Error handling: catch `PDOException` before `RuntimeException`, its parent.
  SQL details belong in server logs; visitors get a generic error message.
- Weight: accept 0.01 through 500.00 kg before rounding to two decimal places.
- P4: use fictional recipient data in tests. Never add passwords or keys to code.

## Recipient retention (Policy P3)

From the project root, preview eligible parcels:

```powershell
C:\xampp\php\php.exe module2_parcel\retention_cleanup.php
```

After reviewing the preview, apply one batch:

```powershell
C:\xampp\php\php.exe module2_parcel\retention_cleanup.php --apply
```

The command is CLI-only and uses the application's database environment settings.
It anonymises names, phone numbers and addresses for up to 100 currently delivered
parcels whose latest Delivered history entry is at least 12 months old. It also
removes free-text history notes while keeping tracking IDs, status, timestamps and
responsible-user IDs. Parcels without delivery history are not eligible. Running
it again skips records already anonymised unless new personal fields or notes
were added. Apply runs are transactional and log only the number processed.

The command must be run regularly by an authorised administrator (for example,
daily through Windows Task Scheduler); adding this file does not schedule it.
Coordinate proof-photo deletion, backup retention and any other copies of personal
data with Module 3 and the database administrator. This command alone does not
establish full P3 compliance across the whole application.

## Demonstration and testing

Record input, expected result and actual result for at least these cases:

1. SQL injection text in seller search and public tracking.
2. Script markup in recipient address: displayed as text, never executed.
3. Invalid phone format and overlong name/address.
4. Negative, non-numeric, zero, 0.001 and over-500 weight; 0.01 and 500 accepted.
5. Another seller's parcel ID and unauthenticated/non-Seller access.
6. Missing or invalid CSRF token during registration.
7. Invalid tracking format and the eleventh public lookup inside 15 minutes.
8. Database exceptions: generic response with no SQL details in the HTML.
9. Retention in a disposable database: recent deliveries and undelivered parcels
   stay unchanged; expired deliveries are anonymised; dry-run changes nothing.

Use a disposable database for fault injection and retention tests. Never delete
or rename a live table to demonstrate exception handling.
