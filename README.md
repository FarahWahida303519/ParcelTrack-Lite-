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
* **XAMPP** or **Laragon** (PHP 8.0+ and MySQL / MariaDB).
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
> Database credentials are configured in [`db.php`](db.php):
> * **Host:** `localhost`
> * **Database Name:** `parceltrack_db`
> * **Username:** `root`
> * **Password:** `""` *(empty)*

---

### Step 3: Run the Application

You can run the application using either method:

#### Method A: Built-in PHP Server (Recommended - Fastest)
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

## 🔑 2. Pre-Configured Test Accounts

| Role | Username | Password | Features & Accessible Pages |
| :--- | :--- | :--- | :--- |
| **Admin** | `admin` | `admin123` | • Overview Analytics: [`admin_dashboard.php`](module3_delivery/admin_dashboard.php)<br>• Assign Parcels to Riders: [`admin_assign.php`](module3_delivery/admin_assign.php)<br>• Create Rider Accounts: [`admin_create_rider.php`](module1_user/admin_create_rider.php) |
| **Seller** | `seller1` | `seller123` | • Register New Parcels: [`register_parcel.php`](module2_parcel/register_parcel.php)<br>• View & Search Own Parcels: [`my_parcels.php`](module2_parcel/my_parcels.php) |
| **Rider** | `rider1` | `rider123` | • View Assigned Deliveries: [`rider_parcels.php`](module3_delivery/rider_parcels.php)<br>• Update Status & Upload Proof: [`update_status.php`](module3_delivery/update_status.php) |
| **Public** | *(No login)* | *(No login)* | • Public Parcel Tracking: [`public_track.php`](module2_parcel/public_track.php)<br>*(Try sample tracking number: `TRK10001`)* |

---

## 📁 3. System Architecture & Modular Structure

```text
ParcelTrack-Lite-/
│
├── database.sql                  # MySQL schema, foreign keys, and seed data
├── db.php                        # Shared database connection and session handler
├── security_helpers.php          # Shared security helpers: sessions, access control, CSRF, output encoding, and audit logging
├── style.css                     # Responsive styles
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
│   └── public_track.php          # Public parcel tracking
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

## 📜 5. Security Policies Compliance (KirimCepat Sdn. Bhd.)

* **Policy P1 (Access Control):** Strict least-privilege enforcement. Sellers only see their own parcels; Riders only see parcels assigned to them; Admin features are restricted on the server.
* **Policy P2 (Password & Authentication):** The assignment requires at least 10 characters. The current application uses a user-requested minimum of 6 characters (maximum 128) during registration, rider creation and password changes. This override does not meet the assignment's 10-character minimum; restore 10 for Policy P2 compliance.
* **Policy P3 (Personal Data Protection - PDPA 2010):** Consumer names, phone numbers, and delivery addresses are kept strictly confidential. The public tracking page displays **only** status, date, and time.
* **Policy P4 (Secure Development):** No sensitive credentials written into production code. Test databases use synthetic dummy customer data.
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

## ⚖️ License & Academic Declaration
This project is developed for educational purposes as part of the **STTCK3033 Secure Software Development** curriculum. All rights reserved by the respective team members.
