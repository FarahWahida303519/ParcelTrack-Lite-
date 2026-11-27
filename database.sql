-- ParcelTrack Lite Database Schema
-- Database Name: parceltrack_db

CREATE DATABASE IF NOT EXISTS `parceltrack_db`;
USE `parceltrack_db`;

-- 1. Users Table (Module 1)
-- Stores accounts for Admin, Seller, and Rider
CREATE TABLE IF NOT EXISTS `users` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `username` VARCHAR(50) NOT NULL UNIQUE,
    `password` VARCHAR(255) NOT NULL, -- Stored simply as requested (baseline functional)
    `full_name` VARCHAR(100) NOT NULL,
    `role` ENUM('admin', 'seller', 'rider') NOT NULL,
    `phone` VARCHAR(20) NULL,
    `status` ENUM('active', 'disabled') DEFAULT 'active',
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 2. Parcels Table (Module 2 & Module 3)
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

-- 3. Parcel Status History Table (Module 2 & Module 3)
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

-- Default Seed Accounts (for immediate testing):
-- Admin: admin / admin123
-- Seller: seller1 / seller123
-- Rider: rider1 / rider123
INSERT INTO `users` (`id`, `username`, `password`, `full_name`, `role`, `phone`, `status`) VALUES
(1, 'admin', 'admin123', 'System Administrator', 'admin', '012-3456789', 'active'),
(2, 'seller1', 'seller123', 'Ahmad Enterprise (Seller)', 'seller', '013-9876543', 'active'),
(3, 'rider1', 'rider123', 'Mohd Farhan (Rider)', 'rider', '019-1122334', 'active')
ON DUPLICATE KEY UPDATE `username`=`username`;

-- Sample Parcel for initial tracking demonstration
INSERT INTO `parcels` (`id`, `tracking_number`, `seller_id`, `assigned_rider_id`, `recipient_name`, `recipient_phone`, `recipient_address`, `parcel_weight`, `current_status`) VALUES
(1, 'TRK10001', 2, 3, 'Siti Nurhaliza', '017-8899001', 'No. 12, Jalan Sultanah, 05250 Alor Setar, Kedah', 1.50, 'Assigned')
ON DUPLICATE KEY UPDATE `tracking_number`=`tracking_number`;

INSERT INTO `parcel_status_history` (`id`, `parcel_id`, `status`, `changed_by_user_id`, `notes`) VALUES
(1, 1, 'Registered', 2, 'Parcel registered by seller'),
(2, 1, 'Assigned', 1, 'Assigned to Mohd Farhan')
ON DUPLICATE KEY UPDATE `id`=`id`;
