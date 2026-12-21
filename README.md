# 📦 ParcelTrack Lite - Secure Parcel Tracking System
**Course:** STTCK3033 Secure Software Development  
**Assessment:** Project (30%) – Practical Skills (CLO2, P4/D)  
**Team Structure:** Group of Three (3) Members  

---

## 👥 Group Members & Module Allocation

| Member | Matric No. | Module Assigned | Functional Scope |
| :--- | :--- | :--- | :--- |
| **Member 1** | *Hannah(306871)* | **Module 1:** Login & User Management | Auth (Login/Logout), Seller self-registration, Admin-managed Rider accounts, Change password. |
| **Member 2** | *Farah Wahida(303519)* | **Module 2:** Parcel Registration & Tracking | Parcel registration, unique tracking generator, Seller parcel search, Public tracking page. |
| **Member 3** | *Varnnasa(306507)* | **Module 3:** Delivery Update & Admin Dashboard | Parcel dispatch/assignment, Rider deliveries, Proof-of-delivery photo upload, Admin metrics dashboard. |

---

## 🚀 1. Quick Installation & Setup Guide

### Prerequisites
* **XAMPP** or **Laragon** (PHP 8.0+ with Argon2id support and MySQL / MariaDB).
* PHP extensions: `pdo_mysql`, `mysqli`, `mbstring` and `fileinfo`.
* Web Browser (Chrome, Firefox, or Edge).

---

### Step 1: Clone Repository
```bash
git clone https://github.com/FarahWahida303519/ParcelTrack-Lite-.git
cd ParcelTrack-Lite-
```

---

### Step 2: Database Setup
1. Open **XAMPP Control Panel** and click **Start** next to **MySQL** (and **Apache** if using phpMyAdmin).
2. Open **phpMyAdmin** (`http://localhost/phpmyadmin`).
3. Click the **Import** tab and choose [`database.sql`](database.sql).
4. Click **Go / Import**.  
   *(This automatically creates `parceltrack_db`, all required relational tables, and pre-loads demo accounts).*

> **Note on Database Connection:**  
> Database credentials are configured in [`db/db.php`](db/db.php):
> * **Host:** `localhost`
> * **Database Name:** `parceltrack_db`
> * **Username:** `root`
> * **Password:** `""` *(empty; local development default)*
>
> Override these defaults using `PARCELTRACK_DB_HOST`, `PARCELTRACK_DB_NAME`, `PARCELTRACK_DB_USER` and `PARCELTRACK_DB_PASS`. Keep credentials outside source code. For deployment, use a dedicated database account with only the permissions the application needs; database/table creation in `db/db.php` also needs to be moved to an installation step.

---

### Step 3: Run the Application

You can run the application using either method:

#### Method A: Built-in PHP Server (Local Development)
Open your terminal in the project directory and run:
```bash
php -S localhost:8000
```
Open your browser to: **[http://localhost:8000](http://localhost:8000)**

#### Method B: Using XAMPP Apache
1. Copy or clone this folder into your XAMPP web root: `C:\xampp\htdocs\parceltrack`
2. Start both **Apache** and **MySQL** in XAMPP.
3. Open your browser to: **[http://localhost/parceltrack/index.php](http://localhost/parceltrack/index.php)**

---

## 🔑 2. Test Accounts and Admin Setup

| Role | Username | Password | Features & Accessible Pages |
| :--- | :--- | :--- | :--- |
| **Admin** | `admin` | Set a known password hash before use | • Overview Analytics: [`admin_dashboard.php`](module3_delivery/admin_dashboard.php)<br>• Assign Parcels to Riders: [`admin_assign.php`](module3_delivery/admin_assign.php)<br>• Create Rider Accounts: [`admin_create_rider.php`](module1_user/admin_create_rider.php) |
| **Seller** | `seller1` | Set a known password hash or self-register | • Register New Parcels: [`register_parcel.php`](module2_parcel/register_parcel.php)<br>• View & Search Own Parcels: [`my_parcels.php`](module2_parcel/my_parcels.php) |
| **Rider** | `rider1` | Set a known password hash or create through Admin | • View Assigned Deliveries: [`rider_parcels.php`](module3_delivery/rider_parcels.php)<br>• Update Status & Upload Proof: [`update_status.php`](module3_delivery/update_status.php) |
| **Public** | *(No login)* | *(No login)* | • Public Parcel Tracking: [`public_track.php`](module2_parcel/public_track.php)<br>*(Try sample tracking number: `TRK10001`)* |

---

### Setting up an admin account

There is no public admin registration page. The `users` table stores all accounts with a `role` of `admin`, `seller` or `rider`. Provision the initial admin through the database with `role = admin`, `status = active` and a password hash.

The previously documented `admin123` password does not match the admin hash in `database.sql`. Seed-account passwords are therefore not advertised as working credentials here. Generate a hash locally for a password you choose:

```powershell
C:\xampp\php\php.exe -r "echo password_hash('YOUR_NEW_PASSWORD', PASSWORD_ARGON2ID);"
```

Replace the placeholder before running. In phpMyAdmin, edit only the intended account and paste the complete generated hash into its `password` field. Keep the field's Function option unset. Log in using the original password, not the hash. Do not store plaintext passwords in the database or commit real credentials.

Sellers can use self-registration; admins can create riders through the application. Existing short or plaintext seed passwords are not automatically repaired by changing the minimum password length. Re-importing `database.sql` can overwrite seeded password hashes and account statuses; avoid re-importing it into an existing database just to reset one account.

---

## 📁 3. System Architecture & Modular Structure

```text
ParcelTrack-Lite-/
│
├── database.sql                  # MySQL schema, foreign keys, and seed data
├── security_helpers.php          # Shared security helpers: sessions, access control, CSRF, output encoding, and audit logging
├── header.php                    # Shared navigation with role-based links
├── footer.php                    # Shared footer
├── index.php                     # Landing page with public tracking search
├── README.md                     # Setup guide, project details, and architecture
├── Marking_Sheet_STTCK3033_ParcelTrack_3Members.xlsx # Project marking sheet
├── ParcelTrack_case_study_3Members.docx.pdf          # Three-member case study
├── Rubric_Project_STTCK3033_ParcelTrack (1).docx.pdf # Project rubric
│
├── uploads/                      # Project upload folder; private proof storage is configured separately
│
├── css/                         # Shared stylesheets
│   └── style.css                # Responsive styles
│
├── db/                          # Database connection
│   └── db.php                   # Shared database connection and session initialization
│
├── module1_user/                 # [MEMBER 1] Login and User Management
│   ├── login.php                 # Login with role-based redirection
│   ├── logout.php                # Logout and session cleanup
│   ├── register.php              # Seller self-registration
│   ├── admin_create_rider.php    # Admin creates rider accounts
│   ├── change_password.php       # Password change
│   ├── audit_logs.php            # Admin audit log viewer
│   └── rider_form.js             # Rider form client-side behavior
│
├── module2_parcel/               # [MEMBER 2] Parcel Registration and Tracking
│   ├── module2_helpers.php       # Input validation, secure tracking numbers, and tracking rate limiting
│   ├── register_parcel.php       # Seller parcel registration
│   ├── my_parcels.php            # Seller parcel list and search
│   ├── view_parcel.php           # Seller parcel detail view
│   ├── public_track.php          # Public parcel tracking without recipient details
│   ├── retention_cleanup.php     # CLI-only recipient anonymisation; dry-run by default
│   └── SECURITY.md               # Module 2 security controls and test guidance
│
└── module3_delivery/             # [MEMBER 3] Delivery Updates and Admin Dashboard
    ├── admin_assign.php          # Admin assigns parcels to riders
    ├── rider_parcels.php         # Rider views assigned deliveries
    ├── update_status.php         # Rider updates status and uploads proof photo
    ├── view_proof.php            # Serves authorized proof-of-delivery photos
    ├── module3_helpers.php       # Status validation and secure proof-photo handling
    └── admin_dashboard.php       # Parcel metrics and inventory dashboard
```

---

## 🛡️ 4. Server-Side Access Control Matrix

*Enforced on the server for every HTTP request to prevent unauthorized access:*

| System Feature | Public | Seller | Rider | Admin |
| :--- | :---: | :---: | :---: | :---: |
| Self-Registration | ✔ (Seller only) | ❌ | ❌ | ❌ |
| Login / Logout | ✔ | ✔ | ✔ | ✔ |
| Change Password | ❌ | ✔ | ✔ | ✔ |
| Register Parcels | ❌ | ✔ | ❌ | ❌ |
| View Parcel Details (with recipient address) | ❌ | Own Parcels Only | Assigned Parcels Only | All Parcels |
| Search Parcels | ❌ | Own Parcels Only | Assigned Parcels Only | All Parcels |
| Public Tracking Lookup | ✔ (Status only) | ✔ (Status only) | ✔ (Status only) | ✔ (Status only) |
| Assign Parcels to Riders | ❌ | ❌ | ❌ | ✔ |
| Update Status & Upload Proof Photo | ❌ | ❌ | ✔ (Assigned only) | ❌ |
| View Admin Dashboard | ❌ | ❌ | ❌ | ✔ |
| Create Rider Accounts | ❌ | ❌ | ❌ | ✔ |

---

## 📜 5. Security Policies and Current Status (KirimCepat Sdn. Bhd.)

* **Policy P1 (Access Control):** Strict least-privilege enforcement. Sellers only see their own parcels; Riders only see parcels assigned to them; Admin features are restricted on the server.
* **Policy P2 (Password & Authentication):** The assignment requires at least 10 characters. The current application uses a user-requested minimum of 6 characters (maximum 128) during registration, rider creation and password changes. This override does not meet the assignment's 10-character minimum; restore 10 for Policy P2 compliance.
* **Policy P3 (Personal Data Protection):** Public tracking excludes recipient names, phone numbers, addresses and free-text notes. Authorised screens check roles and parcel ownership. A CLI command can anonymise recipient fields and history notes 12 months after the latest delivery. Regular execution and proof-photo/backup retention still need to be arranged. Recipient fields currently have no application-level encryption; this is not a claim of complete legal or policy compliance.
* **Policy P4 (Secure Development):** Database credentials can be supplied through environment variables. Use fictional recipient data for tests and keep passwords, keys and private configuration out of source control.
* **Policy P5 (Logging & Accountability):** Every delivery status transition is timestamped and recorded in `parcel_status_history` with the user ID responsible.

---

## 🔄 6. Complete Delivery Lifecycle

```text
[1. Registered]          --> Seller creates parcel record.
       ↓
[2. Assigned]            --> Admin assigns parcel to an active rider.
       ↓
[3. Out for Delivery]    --> Rider picks up parcel and updates status.
       ↓
[4. Delivered or Failed] --> Rider completes delivery and uploads Proof-of-Delivery photo (JPG/PNG).
```

---

## 🔒 7. Module 2 Security Controls

| Protection | Implementation |
| :--- | :--- |
| Server-side role checks | Only active Sellers can register parcels or use seller parcel pages. |
| Parcel ownership / anti-IDOR | Seller searches use the session seller ID. Detail pages check ownership before displaying personal data and return 404 for missing or unauthorised parcels. |
| SQL injection prevention | PDO prepared statements bind search, tracking and parcel values. Sort columns use a fixed allow-list. |
| XSS prevention | `e()` HTML-encodes displayed recipient data, search input and error messages. |
| CSRF prevention | Registration verifies a session-bound token before writing data. |
| Server-side validation | Recipient name: 2–100 characters; phone: 9–15 digits in the accepted format; address: 5–300 characters; weight: 0.01–500.00 kg. |
| Unpredictable tracking numbers | `random_bytes(6)` produces a `KC-` prefix followed by 12 uppercase hexadecimal characters. The database also enforces uniqueness. |
| Public lookup limits | After 10 lookups from an IP within 15 minutes, further lookups receive HTTP 429. This limit applies to public tracking, not parcel-registration submissions. |
| Public privacy | The lookup retrieves tracking/status information and history status/timestamps without recipient fields or history notes. |
| Safe database errors | `PDOException` is caught before its parent `RuntimeException`; SQL details go to server logs and users see a generic message. |
| Consistent writes | Parcel creation and its initial history entry are committed together or rolled back together. |
| Security audit events | Creation, role/ownership denials and public tracking rate-limit events are logged without full recipient addresses or phone numbers. |

Password hashing is handled by Module 1 using Argon2id. HTML encoding and random tracking IDs are not encryption. See [Module 2 security guidance](module2_parcel/SECURITY.md) for details and test cases.

---

## 🗓️ 8. Recipient Data Retention

Run these commands from the project root. Preview eligible records without changing data:

```powershell
C:\xampp\php\php.exe module2_parcel\retention_cleanup.php
```

After reviewing the preview, anonymise one batch:

```powershell
C:\xampp\php\php.exe module2_parcel\retention_cleanup.php --apply
```

The command is blocked over HTTP. An apply run processes up to 100 currently delivered parcels whose latest `Delivered` history entry is at least 12 months old. It replaces recipient names and addresses with `[Anonymised]`, clears phone numbers and removes free-text history notes. Tracking IDs, status history, timestamps and responsible-user IDs remain.

An administrator must arrange regular execution, for example with Windows Task Scheduler. No recurring schedule is included. Coordinate proof-photo deletion and backup retention separately with Module 3 and the database administrator. No existing project data was anonymised while developing this update.

---

## 🧪 9. Verification and Demonstration

Checks completed for the security update:

- PHP syntax checks on the changed PHP files.
- Password validation boundaries: 6 and 128 accepted when other rules pass; 5 and 129 rejected; letter, number/symbol and username restrictions preserved.
- Weight boundaries, including rejecting `0.001` instead of storing `0.00`.
- Injected database exceptions in isolated page fixtures: generic HTTP 500 responses without SQL details in the HTML.
- Retention dry-run and anonymisation in an isolated SQLite fixture with a MySQL SQL-dialect adapter: expired deliveries selected; recent deliveries, failed parcels, missing delivery history and recent re-deliveries preserved.

These focused checks are not a complete application security test. Retention still needs verification against MySQL/MariaDB because the local MySQL connection was unavailable during the checks. Before assessment, run and document end-to-end tests for SQL injection, stored/reflected XSS, parcel-ID tampering, incorrect roles, CSRF, input boundaries and tracking rate limits. Record the input, expected result, actual result and module owner's name for each case.

For closer alignment with the lecture slides, remaining improvements include parcel-registration rate limiting, successful parcel-view audit logs, alerting and recipient-field encryption. Verify HTTPS and production server settings before internet deployment. Mobile-specific lecture examples do not apply to this PHP web module.

---

## ⚖️ License & Academic Declaration
This project is developed for educational purposes as part of the **STTCK3033 Secure Software Development** curriculum. All rights reserved by the respective team members.
