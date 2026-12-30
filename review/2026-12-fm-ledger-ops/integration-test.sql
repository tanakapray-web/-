-- Isolated test only. Apply previous FM and this review SQL within the same transaction without COMMIT, then run this fixture and roll back.
-- Test only. Run after db-review.sql inside the same test transaction (without its COMMIT).
UPDATE restoration_private.release_state SET enabled=true WHERE singleton;
INSERT INTO auth.users(id,email,email_confirmed_at,created_at,updated_at,aud,role) VALUES ('00000000-0000-4000-8000-000000009011','pray-fixture-1@example.invalid',now(),now(),now(),'authenticated','authenticated'),('00000000-0000-4000-8000-000000009021','pray-fixture-2@example.invalid',now(),now(),now(),'authenticated','authenticated'),('00000000-0000-4000-8000-000000009031','pray-fixture-3@example.invalid',now(),now(),now(),'authenticated','authenticated'),('00000000-0000-4000-8000-000000009041','pray-fixture-4@example.invalid',now(),now(),now(),'authenticated','authenticated');
INSERT INTO auth.sessions(id,user_id,created_at,updated_at) VALUES ('00000000-0000-4000-8000-000000009012','00000000-0000-4000-8000-000000009011',now(),now()),('00000000-0000-4000-8000-000000009022','00000000-0000-4000-8000-000000009021',now(),now()),('00000000-0000-4000-8000-000000009032','00000000-0000-4000-8000-000000009031',now(),now()),('00000000-0000-4000-8000-000000009042','00000000-0000-4000-8000-000000009041',now(),now());
INSERT INTO public.stores(id,name,division,routes) VALUES ('pray-fixture-a','架空A','FM事業部','["テスト経路"]'),('pray-fixture-b','架空B','FM事業部','["別店舗経路"]');
INSERT INTO restoration_private.principals(auth_user_id,name,role,active,primary_store_id) VALUES ('00000000-0000-4000-8000-000000009011','架空1','general',true,'pray-fixture-a'),('00000000-0000-4000-8000-000000009021','架空2','general',true,'pray-fixture-a'),('00000000-0000-4000-8000-000000009031','架空3','general',true,'pray-fixture-a'),('00000000-0000-4000-8000-000000009041','架空4','general',true,'pray-fixture-a');
INSERT INTO restoration_private.store_assignments(auth_user_id,store_id) VALUES ('00000000-0000-4000-8000-000000009021','pray-fixture-a');
INSERT INTO restoration_private.sales_grants(auth_user_id,store_id,feature,can_view,can_edit) VALUES ('00000000-0000-4000-8000-000000009021','pray-fixture-a','cleaning',true,true);
INSERT INTO public.cleaning_masters(id,store_id,name,active) VALUES ('pray-fixture-m','pray-fixture-a','架空FM現場',true),('pray-fixture-mb','pray-fixture-b','別店舗',true);
UPDATE public.cleaning_masters SET unit_price=1000,contract_type='定額' WHERE id='pray-fixture-m';
INSERT INTO public.cleaning_monthly(id,master_id,store_id,month,count,amount_override,note,unit_price_override) VALUES ('pray-fixture-old','pray-fixture-m','pray-fixture-a','2026-11',1,NULL,'原本',NULL);
INSERT INTO restoration_private.sales_grants(auth_user_id,store_id,feature,can_view,can_edit) VALUES ('00000000-0000-4000-8000-000000009031','pray-fixture-a','cleaning',true,false);

INSERT INTO restoration_private.store_assignments(auth_user_id,store_id) VALUES ('00000000-0000-4000-8000-000000009021','pray-fixture-b');
INSERT INTO restoration_private.sales_grants(auth_user_id,store_id,feature,can_view,can_edit) VALUES ('00000000-0000-4000-8000-000000009021','pray-fixture-b','cleaning',true,true);
INSERT INTO public.cleaning_masters(id,store_id,name,active,contract_type,unit_price,sort_order,parent_id) VALUES ('pray-fixture-child','pray-fixture-a','架空子',true,'回数制',100,10,'pray-fixture-m'),('pray-fixture-sort','pray-fixture-a','架空別親',true,'定額',500,50,NULL);
INSERT INTO public.cleaning_monthly(id,master_id,store_id,month,count,note) VALUES ('pray-fixture-child-old','pray-fixture-child','pray-fixture-a','2026-11',3,'子の原本');
SELECT set_config('request.jwt.claims','{"sub":"00000000-0000-4000-8000-000000009021","role":"authenticated","session_id":"00000000-0000-4000-8000-000000009022"}',true);
SELECT set_config('request.jwt.claim.sub','00000000-0000-4000-8000-000000009021',true);
SET LOCAL ROLE authenticated;
DO $test$ DECLARE x jsonb; e jsonb; t jsonb; m jsonb; nid text; oldmonths jsonb;
BEGIN
 SELECT jsonb_agg(to_jsonb(r) ORDER BY id) INTO oldmonths FROM public.cleaning_monthly r WHERE id IN ('pray-fixture-old','pray-fixture-child-old');
 SELECT jsonb_agg(to_jsonb(a) ORDER BY id) INTO e FROM public.cleaning_masters a WHERE id IN ('pray-fixture-m','pray-fixture-sort');
 x:=public.app_fm_ledger_manage('reorder',jsonb_build_object('id','pray-fixture-sort','direction','up','expected',e));
 IF NOT (SELECT sort_order FROM public.cleaning_masters WHERE id='pray-fixture-sort')<(SELECT sort_order FROM public.cleaning_masters WHERE id='pray-fixture-m') THEN RAISE EXCEPTION 'reorder failed'; END IF;
 BEGIN PERFORM public.app_fm_ledger_manage('reorder',jsonb_build_object('id','pray-fixture-sort','direction','down','expected',e));RAISE EXCEPTION 'stale accepted';EXCEPTION WHEN SQLSTATE 'PT409' THEN NULL;END;
 SELECT to_jsonb(a)||'{"store_id":"pray-fixture-b"}' INTO t FROM public.cleaning_masters a WHERE id='pray-fixture-m';
 SELECT jsonb_agg(to_jsonb(a) ORDER BY id) INTO e FROM public.cleaning_masters a WHERE id IN ('pray-fixture-m','pray-fixture-child');
 BEGIN PERFORM public.app_fm_ledger_manage('move',jsonb_build_object('id','pray-fixture-m','month','2026-11','expected',e,'target',t));RAISE EXCEPTION 'registered month moved';EXCEPTION WHEN SQLSTATE 'PT409' THEN NULL;END;
 x:=public.app_fm_ledger_manage('move',jsonb_build_object('id','pray-fixture-m','month','2026-12','expected',e,'target',t));nid:=x->>'new_id';
 IF NOT EXISTS(SELECT 1 FROM public.cleaning_masters WHERE id=nid AND store_id='pray-fixture-b' AND valid_from_month='2026-12' AND active) OR NOT EXISTS(SELECT 1 FROM public.cleaning_masters WHERE parent_id=nid AND moved_from_id='pray-fixture-child' AND store_id='pray-fixture-b') OR NOT EXISTS(SELECT 1 FROM public.cleaning_masters WHERE id='pray-fixture-m' AND NOT active AND valid_until_month='2026-12') THEN RAISE EXCEPTION 'move failed'; END IF;
 IF (SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM public.cleaning_monthly r WHERE id IN ('pray-fixture-old','pray-fixture-child-old')) IS DISTINCT FROM oldmonths THEN RAISE EXCEPTION 'history changed'; END IF;
 SELECT to_jsonb(a) INTO m FROM public.cleaning_masters a WHERE id=nid;
 x:=jsonb_build_object('id','pray-fixture-new-month','master_id',nid,'store_id','pray-fixture-b','count',1,'month','2026-11','expected_master',m);
 BEGIN PERFORM public.app_cleaning_monthly_save(jsonb_build_array(x),'[null]');RAISE EXCEPTION 'pre-move sale accepted';EXCEPTION WHEN SQLSTATE '42501' THEN NULL;END;
 x:=public.app_cleaning_monthly_save(jsonb_build_array(x||'{"month":"2026-12"}'),'[null]');
 IF x->0->>'store_id'<>'pray-fixture-b' THEN RAISE EXCEPTION 'new sale failed';END IF;
 SELECT jsonb_agg(to_jsonb(a)) INTO e FROM public.cleaning_masters a WHERE id=nid OR parent_id=nid;
 x:=public.app_fm_ledger_manage('archive',jsonb_build_object('id',nid,'month','2026-12','expected',e));
 IF NOT EXISTS(SELECT 1 FROM public.cleaning_monthly WHERE id='pray-fixture-new-month') OR EXISTS(SELECT 1 FROM public.cleaning_masters WHERE (id=nid OR parent_id=nid) AND active) THEN RAISE EXCEPTION 'archive failed';END IF;
 IF has_table_privilege('authenticated','public.cleaning_monthly','DELETE') OR has_function_privilege('anon','public.app_fm_ledger_manage(text,jsonb)','EXECUTE') OR has_table_privilege('authenticated','restoration_private.fm_ledger_ops_backup_masters','SELECT') THEN RAISE EXCEPTION 'privilege leak';END IF;
END $test$;
RESET ROLE;
SELECT set_config('request.jwt.claims','{"sub":"00000000-0000-4000-8000-000000009031","role":"authenticated","session_id":"00000000-0000-4000-8000-000000009032"}',true);
SELECT set_config('request.jwt.claim.sub','00000000-0000-4000-8000-000000009031',true);
SET LOCAL ROLE authenticated;
DO $test$ BEGIN BEGIN PERFORM public.app_fm_ledger_manage('archive','{"id":"pray-fixture-sort","month":"2026-12","expected":[]}');RAISE EXCEPTION 'view-only archive accepted';EXCEPTION WHEN SQLSTATE '42501' THEN NULL;END; END $test$;
RESET ROLE;

ROLLBACK;
