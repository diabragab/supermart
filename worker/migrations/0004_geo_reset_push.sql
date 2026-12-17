-- map location per saved address ([[lat,lng]|null,...] parallel to users.addr) and on each order ("lat,lng")
ALTER TABLE users ADD COLUMN geo TEXT;
ALTER TABLE orders ADD COLUMN geo TEXT;
-- forgot password: the shop sends the code to the customer (WhatsApp / call), customer types it with a new password
CREATE TABLE resets (uid TEXT PRIMARY KEY, code TEXT NOT NULL, exp INTEGER NOT NULL, t INTEGER NOT NULL);
-- phones that get push notifications (Firebase Cloud Messaging tokens)
CREATE TABLE push (token TEXT PRIMARY KEY, uid TEXT NOT NULL, t INTEGER NOT NULL);
CREATE INDEX push_uid ON push(uid);
