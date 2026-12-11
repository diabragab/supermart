-- accounts moved from Firebase: their password still lives in Firebase Auth under this hidden login email.
-- The first successful sign-in checks it there once, saves the new hash here and clears fbe.
ALTER TABLE users ADD COLUMN fbe TEXT;
