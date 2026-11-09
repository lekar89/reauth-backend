-- The prototype no longer stores a consent reference with the face photo.
-- Apply after 005_claimed_subject.sql, before starting the updated API.
ALTER TABLE face_references DROP COLUMN IF EXISTS consent_record_ref;
