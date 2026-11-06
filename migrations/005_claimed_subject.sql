-- A QR may be issued for a resource before the scanning employee is known.
-- The first enrolled device to claim it supplies the verification subject.
-- Apply after 004_evidence.sql, before deploying the updated API.

ALTER TABLE verification_requests
    ALTER COLUMN user_id DROP NOT NULL,
    ALTER COLUMN expected_user_id DROP NOT NULL;

-- Completed requests written by the former one-user flow already have a
-- known subject. Keep those results readable after the API upgrade.
UPDATE verification_requests
SET result = jsonb_set(result, '{subject_user_id}', to_jsonb(expected_user_id))
WHERE result IS NOT NULL AND NOT result ? 'subject_user_id'
  AND expected_user_id IS NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'claimed_request_has_subject'
          AND conrelid = 'verification_requests'::regclass
    ) THEN
        ALTER TABLE verification_requests
            ADD CONSTRAINT claimed_request_has_subject
            CHECK (state NOT IN ('claimed', 'processing', 'completed') OR user_id IS NOT NULL);
    END IF;
END $$;
