-- short log of refused sign-ins (for support); the daily clean-up keeps 14 days
CREATE TABLE logs (t INTEGER NOT NULL, path TEXT, code TEXT, detail TEXT);
CREATE INDEX logs_t ON logs(t);
