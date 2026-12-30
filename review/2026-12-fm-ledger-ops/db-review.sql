BEGIN;
SET LOCAL lock_timeout='5s';
SELECT pg_catalog.pg_advisory_xact_lock(781923,1);
SELECT pg_catalog.pg_advisory_xact_lock(781923,2);
LOCK TABLE public.cleaning_masters IN ACCESS EXCLUSIVE MODE;
LOCK TABLE public.cleaning_monthly IN ACCESS EXCLUSIVE MODE;
CREATE TABLE restoration_private.fm_ledger_ops_backup_masters AS TABLE public.cleaning_masters;
CREATE TABLE restoration_private.fm_ledger_ops_backup_monthly AS TABLE public.cleaning_monthly;
REVOKE ALL ON TABLE restoration_private.fm_ledger_ops_backup_masters,restoration_private.fm_ledger_ops_backup_monthly FROM PUBLIC,anon,authenticated;
ALTER TABLE restoration_private.fm_ledger_ops_backup_masters ENABLE ROW LEVEL SECURITY;
ALTER TABLE restoration_private.fm_ledger_ops_backup_monthly ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.cleaning_masters ADD COLUMN valid_from_month text, ADD COLUMN valid_until_month text, ADD COLUMN moved_from_id text;
CREATE FUNCTION restoration_private.fm_contract_for_month(m public.cleaning_masters, p_month text)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path TO '' AS $$
 SELECT p_month ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'
 AND (m.valid_from_month IS NULL OR m.valid_from_month<=p_month)
 AND (m.valid_until_month IS NULL OR p_month<m.valid_until_month)
 AND (m.active IS DISTINCT FROM false OR m.valid_until_month IS NOT NULL);
$$;
REVOKE ALL ON FUNCTION restoration_private.fm_contract_for_month(public.cleaning_masters,text) FROM PUBLIC,anon;
CREATE OR REPLACE FUNCTION restoration_private.cleaning_monthly_save(p_rows jsonb,p_expected jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path TO '' AS $$
DECLARE
 idx integer; rec public.cleaning_monthly%ROWTYPE; old public.cleaning_monthly%ROWTYPE;
 master public.cleaning_masters%ROWTYPE; saved public.cleaning_monthly%ROWTYPE; item jsonb; expected jsonb;
 result jsonb:='[]'::jsonb; seen text[]:=ARRAY[]::text[]; key text; n integer;
BEGIN
 IF jsonb_typeof(p_rows) IS DISTINCT FROM 'array' OR jsonb_typeof(p_expected) IS DISTINCT FROM 'array'
 OR jsonb_array_length(p_rows) NOT BETWEEN 1 AND 2000 OR jsonb_array_length(p_rows)<>jsonb_array_length(p_expected)
 THEN RAISE EXCEPTION 'Invalid input' USING ERRCODE='22023'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(781923,1);
 PERFORM 1 FROM restoration_private.release_state WHERE singleton FOR SHARE;
 PERFORM 1 FROM restoration_private.principals WHERE auth_user_id=auth.uid() FOR SHARE;
 IF NOT restoration_private.subject_active() THEN RAISE EXCEPTION 'Access denied' USING ERRCODE='42501'; END IF;
 -- Existing table triggers serialize cleaning writes. Take that lock first to avoid deadlocks.
 PERFORM pg_catalog.pg_advisory_xact_lock(781923,2);
 LOCK TABLE public.cleaning_masters IN SHARE MODE;
 LOCK TABLE public.cleaning_monthly IN SHARE ROW EXCLUSIVE MODE;
 FOR idx IN 0..jsonb_array_length(p_rows)-1 LOOP
  item:=p_rows->idx; expected:=p_expected->idx;
  IF jsonb_typeof(item) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Invalid input' USING ERRCODE='22023'; END IF;
  SELECT * INTO rec FROM jsonb_populate_record(NULL::public.cleaning_monthly,item);
  IF rec.id IS NULL OR rec.id='' OR rec.master_id IS NULL OR rec.store_id IS NULL OR rec.month IS NULL
  OR rec.month !~ '^[0-9]{4}-(0[1-9]|1[0-2])$'
  OR NOT restoration_private.cleaning_row_allowed(rec.master_id,rec.store_id,'write')
  OR NOT EXISTS(SELECT 1 FROM public.cleaning_masters m WHERE m.id=rec.master_id AND m.store_id=rec.store_id AND restoration_private.fm_contract_for_month(m,rec.month))
  THEN RAISE EXCEPTION 'Invalid or unauthorized FM input' USING ERRCODE='42501'; END IF;
  SELECT * INTO STRICT master FROM public.cleaning_masters WHERE id=rec.master_id AND store_id=rec.store_id;
  IF item->'expected_master' IS DISTINCT FROM to_jsonb(master) THEN RAISE EXCEPTION 'Contract changed or client needs reload' USING ERRCODE='PT409'; END IF;
  IF rec.count IS NULL OR rec.count<0 OR rec.count::text IN ('NaN','Infinity','-Infinity') OR (rec.unit_price_override IS NOT NULL AND (rec.unit_price_override<0 OR rec.unit_price_override::text IN ('NaN','Infinity','-Infinity'))) OR (rec.amount_override IS NOT NULL AND rec.amount_override::text IN ('NaN','Infinity','-Infinity')) THEN RAISE EXCEPTION 'Invalid amount' USING ERRCODE='22023'; END IF;
  key:=jsonb_build_array(rec.master_id,rec.month)::text;
  IF key=ANY(seen) THEN RAISE EXCEPTION 'Duplicate input' USING ERRCODE='PT409'; END IF;
  seen:=array_append(seen,key);
  SELECT count(*) INTO n FROM public.cleaning_monthly WHERE master_id=rec.master_id AND month=rec.month;
  IF n>1 THEN RAISE EXCEPTION 'Duplicate monthly records' USING ERRCODE='PT409'; END IF;
  SELECT * INTO old FROM public.cleaning_monthly WHERE master_id=rec.master_id AND month=rec.month FOR UPDATE;
  IF FOUND THEN
   IF to_jsonb(old) IS DISTINCT FROM expected OR old.id IS DISTINCT FROM rec.id OR old.store_id IS DISTINCT FROM rec.store_id
   THEN RAISE EXCEPTION 'Monthly record changed' USING ERRCODE='PT409'; END IF;
   UPDATE public.cleaning_monthly SET count=rec.count,amount_override=rec.amount_override,note=rec.note,
    unit_price_override=rec.unit_price_override,
    contract_type_snapshot=coalesce(old.contract_type_snapshot,master.contract_type,'定額'),
    unit_price_snapshot=coalesce(old.unit_price_snapshot,master.unit_price,0) WHERE id=rec.id RETURNING * INTO saved;
  ELSE
   IF expected IS DISTINCT FROM 'null'::jsonb OR EXISTS(SELECT 1 FROM public.cleaning_monthly WHERE id=rec.id)
   THEN RAISE EXCEPTION 'Monthly record changed' USING ERRCODE='PT409'; END IF;
   INSERT INTO public.cleaning_monthly(id,master_id,store_id,month,count,amount_override,note,unit_price_override,contract_type_snapshot,unit_price_snapshot)
   VALUES(rec.id,rec.master_id,rec.store_id,rec.month,rec.count,rec.amount_override,rec.note,rec.unit_price_override,coalesce(master.contract_type,'定額'),coalesce(master.unit_price,0)) RETURNING * INTO saved;
  END IF;
  result:=result||jsonb_build_array(to_jsonb(saved));
 END LOOP;
 RETURN result;
END $$;
CREATE FUNCTION restoration_private.fm_ledger_manage(p_action text,p_input jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path TO '' AS $$
DECLARE root public.cleaning_masters%ROWTYPE; target public.cleaning_masters%ROWTYPE; item public.cleaning_masters%ROWTYPE; parent public.cleaning_masters%ROWTYPE; actual jsonb; ids text[]; ordered text[]; effective text; dest text; newroot text; newid text; i integer; j integer; direction integer; swapid text;
BEGIN
 IF p_action IS NULL OR p_action NOT IN ('archive','move','reorder') OR jsonb_typeof(p_input) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Invalid operation' USING ERRCODE='22023'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(781923,1);
 PERFORM 1 FROM restoration_private.release_state WHERE singleton FOR SHARE;
 PERFORM 1 FROM restoration_private.principals WHERE auth_user_id=auth.uid() FOR SHARE;
 IF NOT restoration_private.subject_active() THEN RAISE EXCEPTION 'Access denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(781923,2);
 LOCK TABLE public.cleaning_masters IN SHARE ROW EXCLUSIVE MODE;
 LOCK TABLE public.cleaning_monthly IN SHARE MODE;
 SELECT * INTO root FROM public.cleaning_masters WHERE id=p_input->>'id';
 IF NOT FOUND OR root.active IS FALSE OR NOT restoration_private.sales_allowed(root.store_id,'cleaning','write') THEN RAISE EXCEPTION 'Access denied' USING ERRCODE='42501'; END IF;
 IF p_action='reorder' THEN
   SELECT array_agg(m.id ORDER BY coalesce(m.sort_order,0),m.id), jsonb_agg(to_jsonb(m) ORDER BY m.id) INTO ordered,actual FROM public.cleaning_masters m
   WHERE m.active IS DISTINCT FROM false AND m.store_id=root.store_id AND
   ((root.parent_id IS NOT NULL AND m.parent_id=root.parent_id) OR (root.parent_id IS NULL AND m.parent_id IS NULL AND coalesce(nullif(m.reg_store,''),'未設定')=coalesce(nullif(root.reg_store,''),'未設定') AND coalesce(nullif(m.closing_date,''),'未設定')=coalesce(nullif(root.closing_date,''),'未設定')));
   IF (jsonb_typeof(p_input->'expected') IS DISTINCT FROM 'array' OR NOT (actual @> (p_input->'expected') AND (p_input->'expected') @> actual) OR jsonb_array_length(actual)<>jsonb_array_length(p_input->'expected')) THEN RAISE EXCEPTION 'Ordering changed' USING ERRCODE='PT409'; END IF;
   direction:=CASE p_input->>'direction' WHEN 'up' THEN -1 WHEN 'down' THEN 1 ELSE 0 END;
   i:=array_position(ordered,root.id);j:=i+direction;
   IF direction=0 OR j<1 OR j>cardinality(ordered) THEN RAISE EXCEPTION 'Invalid position' USING ERRCODE='22023'; END IF;
   swapid:=ordered[j];ordered[j]:=root.id;ordered[i]:=swapid;
   FOR i IN 1..cardinality(ordered) LOOP UPDATE public.cleaning_masters SET sort_order=i*10 WHERE id=ordered[i]; END LOOP;
   RETURN jsonb_build_object('ok',true);
 END IF;
 effective:=p_input->>'month';
 IF effective IS NULL OR effective !~ '^[0-9]{4}-(0[1-9]|1[0-2])$' THEN RAISE EXCEPTION 'Invalid month' USING ERRCODE='22023'; END IF;
 -- Include active direct children when closing or moving a parent; never affect archives.
 SELECT array_agg(m.id ORDER BY m.id), jsonb_agg(to_jsonb(m) ORDER BY m.id) INTO ids,actual FROM public.cleaning_masters m
 WHERE m.active IS DISTINCT FROM false AND (m.id=root.id OR m.parent_id=root.id);
 IF (jsonb_typeof(p_input->'expected') IS DISTINCT FROM 'array' OR NOT (actual @> (p_input->'expected') AND (p_input->'expected') @> actual) OR jsonb_array_length(actual)<>jsonb_array_length(p_input->'expected')) THEN RAISE EXCEPTION 'Contract changed' USING ERRCODE='PT409'; END IF;
 IF EXISTS(SELECT 1 FROM public.cleaning_masters m WHERE m.id=ANY(ids) AND (m.store_id<>root.store_id OR (m.valid_from_month IS NOT NULL AND effective<m.valid_from_month))) THEN RAISE EXCEPTION 'Invalid contract group or date' USING ERRCODE='22023'; END IF;
 IF EXISTS(SELECT 1 FROM public.cleaning_masters m WHERE m.active IS DISTINCT FROM false AND m.parent_id=ANY(ids) AND NOT m.id=ANY(ids)) THEN RAISE EXCEPTION 'Nested contract not supported' USING ERRCODE='22023'; END IF;
 IF p_action='archive' THEN
   UPDATE public.cleaning_masters SET active=false,valid_until_month=effective WHERE id=ANY(ids);
   RETURN jsonb_build_object('ok',true,'affected',cardinality(ids));
 END IF;
 SELECT * INTO target FROM jsonb_populate_record(NULL::public.cleaning_masters,p_input->'target');
 dest:=target.store_id;
 IF dest IS NULL OR NOT restoration_private.sales_allowed(dest,'cleaning','write') OR NOT restoration_private.fm_store_eligible(dest) THEN RAISE EXCEPTION 'Destination access denied' USING ERRCODE='42501'; END IF;
 IF nullif(btrim(target.name),'') IS NULL OR target.contract_type IS NULL OR target.contract_type NOT IN ('定額','回数制','スポット','その他売上','商品売上') OR target.unit_price IS NULL OR target.unit_price<0 OR target.unit_price::text IN ('NaN','Infinity','-Infinity') THEN RAISE EXCEPTION 'Invalid contract' USING ERRCODE='22023'; END IF;
 IF target.parent_id IS NOT NULL THEN
   SELECT * INTO parent FROM public.cleaning_masters WHERE id=target.parent_id;
   IF NOT FOUND OR parent.store_id<>dest OR parent.parent_id IS NOT NULL OR parent.active IS FALSE OR parent.id=ANY(ids) OR cardinality(ids)>1 OR (parent.valid_from_month IS NOT NULL AND parent.valid_from_month>effective) THEN RAISE EXCEPTION 'Invalid destination parent' USING ERRCODE='22023'; END IF;
 END IF;
 IF EXISTS(SELECT 1 FROM public.cleaning_monthly WHERE master_id=ANY(ids) AND month>=effective) THEN RAISE EXCEPTION 'Sales already registered in selected or later month' USING ERRCODE='PT409'; END IF;
 newroot:=pg_catalog.gen_random_uuid()::text;
 UPDATE public.cleaning_masters SET active=false,valid_until_month=effective WHERE id=ANY(ids);
 INSERT INTO public.cleaning_masters(id,store_id,parent_id,name,contract_no,contract_type,unit_price,sort_order,note,active,closing_date,reg_store,billing_code,valid_from_month,moved_from_id)
 VALUES(newroot,dest,target.parent_id,target.name,target.contract_no,target.contract_type,target.unit_price,coalesce((SELECT max(sort_order) FROM public.cleaning_masters WHERE store_id=dest AND active IS DISTINCT FROM false),0)+1,target.note,true,target.closing_date,target.reg_store,target.billing_code,effective,root.id);
 FOR item IN SELECT * FROM public.cleaning_masters WHERE id=ANY(ids) AND id<>root.id ORDER BY coalesce(sort_order,0),id LOOP
   newid:=pg_catalog.gen_random_uuid()::text;
   INSERT INTO public.cleaning_masters(id,store_id,parent_id,name,contract_no,contract_type,unit_price,sort_order,note,active,closing_date,reg_store,billing_code,valid_from_month,moved_from_id)
   VALUES(newid,dest,newroot,item.name,item.contract_no,item.contract_type,item.unit_price,item.sort_order,item.note,true,item.closing_date,item.reg_store,item.billing_code,effective,item.id);
 END LOOP;
 RETURN jsonb_build_object('ok',true,'affected',cardinality(ids),'new_id',newroot);
END $$;
REVOKE ALL ON FUNCTION restoration_private.fm_ledger_manage(text,jsonb) FROM PUBLIC,anon;
GRANT EXECUTE ON FUNCTION restoration_private.fm_ledger_manage(text,jsonb) TO authenticated;
CREATE FUNCTION public.app_fm_ledger_manage(p_action text,p_input jsonb) RETURNS jsonb LANGUAGE sql SECURITY INVOKER SET search_path TO '' AS $$ SELECT restoration_private.fm_ledger_manage(p_action,p_input); $$;
REVOKE ALL ON FUNCTION public.app_fm_ledger_manage(text,jsonb) FROM PUBLIC,anon;
GRANT EXECUTE ON FUNCTION public.app_fm_ledger_manage(text,jsonb) TO authenticated;
CREATE OR REPLACE FUNCTION restoration_private.cleaning_master_save(p_row jsonb,p_expected jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path TO '' AS $$
DECLARE rec public.cleaning_masters%ROWTYPE; old public.cleaning_masters%ROWTYPE; saved public.cleaning_masters%ROWTYPE; parent public.cleaning_masters%ROWTYPE;
BEGIN
 IF jsonb_typeof(p_row) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Invalid input' USING ERRCODE='22023'; END IF;
 SELECT * INTO rec FROM jsonb_populate_record(NULL::public.cleaning_masters,p_row);
 IF rec.id IS NULL OR rec.id='' OR rec.store_id IS NULL OR nullif(btrim(rec.name),'') IS NULL OR rec.contract_type IS NULL OR rec.contract_type NOT IN ('定額','回数制','スポット','その他売上','商品売上') OR rec.unit_price IS NULL OR rec.unit_price<0 OR rec.unit_price::text IN ('NaN','Infinity','-Infinity') THEN RAISE EXCEPTION 'Invalid contract' USING ERRCODE='22023'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(781923,1);
 PERFORM 1 FROM restoration_private.release_state WHERE singleton FOR SHARE;
 PERFORM 1 FROM restoration_private.principals WHERE auth_user_id=auth.uid() FOR SHARE;
 IF NOT restoration_private.sales_allowed(rec.store_id,'cleaning','write') OR NOT restoration_private.fm_store_eligible(rec.store_id) THEN RAISE EXCEPTION 'Access denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(781923,2);
 LOCK TABLE public.cleaning_masters IN SHARE ROW EXCLUSIVE MODE;
 LOCK TABLE public.cleaning_monthly IN SHARE ROW EXCLUSIVE MODE;
 SELECT * INTO old FROM public.cleaning_masters WHERE id=rec.id FOR UPDATE;
 IF FOUND THEN
  IF old.store_id IS DISTINCT FROM rec.store_id OR old.parent_id IS DISTINCT FROM rec.parent_id OR to_jsonb(old) IS DISTINCT FROM p_expected THEN RAISE EXCEPTION 'Contract changed' USING ERRCODE='PT409'; END IF;
  IF old.active IS FALSE THEN RAISE EXCEPTION 'Inactive contract' USING ERRCODE='42501'; END IF;
  -- Freeze previously registered months before a contract rate/type changes.
  -- Only newly added snapshot columns are written; all original monthly fields remain untouched.
  IF old.unit_price IS DISTINCT FROM rec.unit_price OR old.contract_type IS DISTINCT FROM rec.contract_type THEN
   UPDATE public.cleaning_monthly SET contract_type_snapshot=coalesce(contract_type_snapshot,old.contract_type,'定額'),unit_price_snapshot=coalesce(unit_price_snapshot,old.unit_price,0)
   WHERE master_id=old.id AND store_id=old.store_id AND (contract_type_snapshot IS NULL OR unit_price_snapshot IS NULL);
  END IF;
  UPDATE public.cleaning_masters SET name=rec.name,contract_no=rec.contract_no,billing_code=rec.billing_code,closing_date=rec.closing_date,reg_store=rec.reg_store,contract_type=rec.contract_type,unit_price=rec.unit_price,note=rec.note WHERE id=old.id RETURNING * INTO saved;
 ELSE
  IF coalesce(p_expected,'null'::jsonb) IS DISTINCT FROM 'null'::jsonb THEN RAISE EXCEPTION 'Contract changed' USING ERRCODE='PT409'; END IF;
  IF rec.parent_id IS NOT NULL THEN
   SELECT * INTO parent FROM public.cleaning_masters WHERE id=rec.parent_id;
   IF NOT FOUND OR parent.store_id IS DISTINCT FROM rec.store_id OR parent.parent_id IS NOT NULL OR parent.active IS FALSE THEN RAISE EXCEPTION 'Invalid parent' USING ERRCODE='22023'; END IF;
  END IF;
  INSERT INTO public.cleaning_masters(id,store_id,parent_id,name,contract_no,billing_code,closing_date,reg_store,contract_type,unit_price,note,active,sort_order,valid_from_month)
  VALUES(rec.id,rec.store_id,rec.parent_id,rec.name,rec.contract_no,rec.billing_code,rec.closing_date,rec.reg_store,rec.contract_type,rec.unit_price,rec.note,true,coalesce((SELECT max(sort_order) FROM public.cleaning_masters WHERE store_id=rec.store_id),0)+1,parent.valid_from_month) RETURNING * INTO saved;
 END IF;
 RETURN to_jsonb(saved);
END $$;

DO $verify$ BEGIN
IF (SELECT count(*) FROM public.cleaning_masters)<>(SELECT count(*) FROM restoration_private.fm_ledger_ops_backup_masters)
OR (SELECT count(*) FROM public.cleaning_monthly)<>(SELECT count(*) FROM restoration_private.fm_ledger_ops_backup_monthly)
OR EXISTS((SELECT to_jsonb(a)-'valid_from_month'-'valid_until_month'-'moved_from_id' FROM public.cleaning_masters a EXCEPT SELECT to_jsonb(a) FROM restoration_private.fm_ledger_ops_backup_masters a) UNION ALL (SELECT to_jsonb(a) FROM restoration_private.fm_ledger_ops_backup_masters a EXCEPT SELECT to_jsonb(a)-'valid_from_month'-'valid_until_month'-'moved_from_id' FROM public.cleaning_masters a))
OR EXISTS((SELECT to_jsonb(a) FROM public.cleaning_monthly a EXCEPT SELECT to_jsonb(a) FROM restoration_private.fm_ledger_ops_backup_monthly a) UNION ALL (SELECT to_jsonb(a) FROM restoration_private.fm_ledger_ops_backup_monthly a EXCEPT SELECT to_jsonb(a) FROM public.cleaning_monthly a))
OR has_table_privilege('authenticated','restoration_private.fm_ledger_ops_backup_monthly','SELECT') OR has_table_privilege('anon','restoration_private.fm_ledger_ops_backup_masters','SELECT')
OR has_function_privilege('anon','public.app_fm_ledger_manage(text,jsonb)','EXECUTE') OR has_table_privilege('authenticated','public.cleaning_masters','DELETE') OR has_table_privilege('authenticated','public.cleaning_monthly','DELETE')
THEN RAISE EXCEPTION 'Original or permission verification failed'; END IF;
END $verify$;
COMMIT;
