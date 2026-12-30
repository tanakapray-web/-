-- Emergency stop only. Preserve every row, snapshot and private backup.
-- Run after owner approval and keep snapshot-aware frontend for accurate history.
BEGIN;
REVOKE EXECUTE ON FUNCTION public.app_cleaning_master_save(jsonb,jsonb) FROM authenticated;
REVOKE EXECUTE ON FUNCTION restoration_private.cleaning_master_save(jsonb,jsonb) FROM authenticated;
REVOKE EXECUTE ON FUNCTION public.app_cleaning_monthly_save(jsonb,jsonb) FROM authenticated;
REVOKE EXECUTE ON FUNCTION restoration_private.cleaning_monthly_save(jsonb,jsonb) FROM authenticated;
COMMIT;
