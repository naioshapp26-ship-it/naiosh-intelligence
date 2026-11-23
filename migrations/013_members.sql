-- Members registry: a deleted member is archived (their requests and the audit chain stay intact), never listed
-- again, cannot sign in, and their email and phone are freed for a new account.
ALTER TABLE users ADD COLUMN deleted_at TEXT;
ALTER TABLE users ADD COLUMN notes TEXT;
