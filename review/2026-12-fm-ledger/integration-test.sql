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
SELECT set_config('request.jwt.claims','{"sub":"00000000-0000-4000-8000-000000009021","role":"authenticated","session_id":"00000000-0000-4000-8000-000000009022"}',true);
SELECT set_config('request.jwt.claim.sub','00000000-0000-4000-8000-000000009021',true);
SET LOCAL ROLE authenticated;
DO $test$
DECLARE old jsonb; next jsonb; result jsonb; expected jsonb; m jsonb; 
BEGIN
 SELECT to_jsonb(a) INTO STRICT old FROM public.cleaning_masters a WHERE id='pray-fixture-m';
 next:=old||'{"unit_price":2000,"contract_type":"回数制"}';
 result:=public.app_cleaning_master_save(next,old);
 IF result->>'unit_price'<>'2000' THEN RAISE EXCEPTION 'edit fail'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.cleaning_monthly WHERE id='pray-fixture-old' AND count=1 AND note='原本' AND unit_price_override IS NULL AND amount_override IS NULL AND contract_type_snapshot='定額' AND unit_price_snapshot=1000) THEN RAISE EXCEPTION 'history changed'; END IF;
 BEGIN PERFORM public.app_cleaning_master_save(next,old); RAISE EXCEPTION 'stale master accepted'; EXCEPTION WHEN SQLSTATE 'PT409' THEN NULL; END;
 BEGIN PERFORM public.app_cleaning_master_save(next||'{"store_id":"pray-fixture-b"}',result); RAISE EXCEPTION 'foreign store accepted'; EXCEPTION WHEN SQLSTATE '42501' THEN NULL; END;
 m:=public.app_cleaning_master_save('{"id":"pray-fixture-new","store_id":"pray-fixture-a","name":"架空新規","contract_type":"回数制","unit_price":3000}',NULL);
 IF m->>'id'<>'pray-fixture-new' THEN RAISE EXCEPTION 'create failure'; END IF;
 next:=jsonb_build_object('id','pray-fixture-month','master_id','pray-fixture-new','store_id','pray-fixture-a','month','2026-12','count',3,'unit_price_override',2500,'amount_override',NULL,'note','追加','expected_master',m);
 expected:=jsonb_build_array(NULL);
 result:=public.app_cleaning_monthly_save(jsonb_build_array(next),expected);
 IF result->0->>'count'<>'3' OR result->0->>'unit_price_override'<>'2500' OR result->0->>'unit_price_snapshot'<>'3000' THEN RAISE EXCEPTION 'monthly failure'; END IF;
 BEGIN PERFORM public.app_cleaning_monthly_save(jsonb_build_array(next),expected); RAISE EXCEPTION 'stale monthly accepted'; EXCEPTION WHEN SQLSTATE 'PT409' THEN NULL; END;
 BEGIN PERFORM public.app_cleaning_monthly_save(jsonb_build_array(next||'{"expected_master":{}}'),result); RAISE EXCEPTION 'stale contract accepted'; EXCEPTION WHEN SQLSTATE 'PT409' THEN NULL; END;
 IF has_table_privilege('authenticated','public.cleaning_masters','DELETE') OR has_table_privilege('authenticated','public.cleaning_monthly','DELETE') OR has_function_privilege('authenticated','public.app_cleaning_master_delete(text)','EXECUTE') OR has_function_privilege('anon','public.app_cleaning_master_save(jsonb,jsonb)','EXECUTE') THEN RAISE EXCEPTION 'privilege leak'; END IF;
END $test$;
RESET ROLE;
SELECT set_config('request.jwt.claims','{"sub":"00000000-0000-4000-8000-000000009031","role":"authenticated","session_id":"00000000-0000-4000-8000-000000009032"}',true);
SELECT set_config('request.jwt.claim.sub','00000000-0000-4000-8000-000000009031',true);
SET LOCAL ROLE authenticated;
DO $test$ BEGIN
 BEGIN PERFORM public.app_cleaning_master_save('{"id":"pray-fixture-reject","store_id":"pray-fixture-a","name":"拒否","contract_type":"定額","unit_price":1}',NULL); RAISE EXCEPTION 'view-only write accepted'; EXCEPTION WHEN SQLSTATE '42501' THEN NULL; END;
END $test$;
RESET ROLE;

DO $$ BEGIN IF has_table_privilege('authenticated','restoration_private.fm_ledger_restore_backup_masters','SELECT') OR has_table_privilege('anon','restoration_private.fm_ledger_restore_backup_monthly','SELECT') THEN RAISE EXCEPTION 'Backup access leak'; END IF; END $$;
ROLLBACK;
SELECT 'FM integration PASS' AS result;
