-- ParcelTrack Lite Database Schema (Hardened)
-- Database Name: parceltrack_db

CREATE DATABASE IF NOT EXISTS `parceltrack_db`;
USE `parceltrack_db`;

-- 1. [MODULE 1] Users Table (Owner: Member 1)
-- Passwords stored as Argon2id hashes (Policy P2 & A04:2025)
CREATE TABLE IF NOT EXISTS `users` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `username` VARCHAR(50) NOT NULL UNIQUE,
    `password` VARCHAR(255) NOT NULL,
    `full_name` VARCHAR(100) NOT NULL,
    `role` ENUM('admin', 'seller', 'rider') NOT NULL,
    `phone` VARCHAR(20) NULL,
    `status` ENUM('active', 'disabled') DEFAULT 'active',
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 2. [MODULE 1] Login Attempts Table (Owner: Member 1 - Brute-Force Rate Limiting, A06/A07:2025)
CREATE TABLE IF NOT EXISTS `login_attempts` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `username` VARCHAR(50) NOT NULL,
    `ip_address` VARCHAR(45) NOT NULL,
    `attempted_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_login_user_time` (`username`, `attempted_at`),
    INDEX `idx_login_ip_time` (`ip_address`, `attempted_at`)
);

-- 3. [SHARED: MODULE 1 & MODULE 3] Security Audit Logs Table (Policy P5 & A09:2025)
-- Stores security events without passwords or full recipient addresses
CREATE TABLE IF NOT EXISTS `audit_logs` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `event_type` VARCHAR(60) NOT NULL,
    `actor_user_id` INT NULL,
    `target_info` VARCHAR(120) NULL,
    `ip_address` VARCHAR(45) NOT NULL,
    `details` VARCHAR(255) NOT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX `idx_audit_event_time` (`event_type`, `created_at`)
);

-- 4. [MODULE 2 & MODULE 3] Parcels Table (Shared by Member 2 & Member 3)
CREATE TABLE IF NOT EXISTS `parcels` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `tracking_number` VARCHAR(50) NOT NULL UNIQUE,
    `seller_id` INT NOT NULL,
    `assigned_rider_id` INT NULL,
    `recipient_name` VARCHAR(100) NOT NULL,
    `recipient_phone` VARCHAR(20) NOT NULL,
    `recipient_address` TEXT NOT NULL,
    `parcel_weight` DECIMAL(6,2) NOT NULL,
    `current_status` ENUM('Registered', 'Assigned', 'Out for Delivery', 'Delivered', 'Failed') DEFAULT 'Registered',
    `proof_photo` VARCHAR(255) NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (`seller_id`) REFERENCES `users`(`id`),
    FOREIGN KEY (`assigned_rider_id`) REFERENCES `users`(`id`)
);

-- 5. Parcel Status History Table (Module 2 & Module 3)
CREATE TABLE IF NOT EXISTS `parcel_status_history` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `parcel_id` INT NOT NULL,
    `status` ENUM('Registered', 'Assigned', 'Out for Delivery', 'Delivered', 'Failed') NOT NULL,
    `changed_by_user_id` INT NOT NULL,
    `notes` VARCHAR(255) NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`parcel_id`) REFERENCES `parcels`(`id`) ON DELETE CASCADE,
    FOREIGN KEY (`changed_by_user_id`) REFERENCES `users`(`id`)
);

-- Default Synthetic Seed Accounts (Argon2id hashed; no plaintext passwords in code - Policy P4)
INSERT INTO `users` (`id`, `username`, `password`, `full_name`, `role`, `phone`, `status`) VALUES
(1, 'admin', '$argon2id$v=19$m=65536,t=4,p=1$MWdUTDRrdXI4bmZjLmlRcA$h6SwaOIcm8LNbZu9VCIpXjp4hLaiGdIc0A582uODnzQ', 'System Administrator', 'admin', '012-3456789', 'active'),
(2, 'seller1', '$argon2id$v=19$m=65536,t=4,p=1$RFIudGhuU1REc1JjSi8wbQ$XQD43l4oEf8VEuSYgT43hMsEieuO+Lo6/hQUnMelPgE', 'Ahmad Enterprise (Seller)', 'seller', '013-9876543', 'active'),
(3, 'rider1', '$argon2id$v=19$m=65536,t=4,p=1$QVA0akRDV3ptdWRUUEpJSw$9xuYqmR/VY2xtr8sYm9uyLqPonO1YDKymZWMCHx4s1o', 'Mohd Farhan (Rider)', 'rider', '019-1122334', 'active')
ON DUPLICATE KEY UPDATE `password` = VALUES(`password`), `status` = VALUES(`status`);

-- Sample Synthetic Parcel for initial tracking demonstration (Policy P4: no real consumer data)
INSERT INTO `parcels` (`id`, `tracking_number`, `seller_id`, `assigned_rider_id`, `recipient_name`, `recipient_phone`, `recipient_address`, `parcel_weight`, `current_status`) VALUES
(1, 'TRK10001', 2, 3, 'Demo Recipient', '017-0001001', 'No. 12, Jalan Contoh, 05250 Alor Setar, Kedah', 1.50, 'Assigned')
ON DUPLICATE KEY UPDATE `tracking_number`=`tracking_number`;

INSERT INTO `parcel_status_history` (`id`, `parcel_id`, `status`, `changed_by_user_id`, `notes`) VALUES
(1, 1, 'Registered', 2, 'Parcel registered by seller'),
(2, 1, 'Assigned', 1, 'Assigned to Mohd Farhan')
ON DUPLICATE KEY UPDATE `id`=`id`;
