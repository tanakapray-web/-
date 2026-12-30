BEGIN;
REVOKE EXECUTE ON FUNCTION public.app_fm_ledger_manage(text,jsonb) FROM authenticated;
REVOKE EXECUTE ON FUNCTION restoration_private.fm_ledger_manage(text,jsonb) FROM authenticated;
-- If monthly operation also needs emergency stop, revoke both monthly save wrappers with separate review.
-- Do not drop added columns, new contracts, monthly data or backups; keep updated read UI.
COMMIT;
