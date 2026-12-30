-- Review candidate only; do not run against production before approval and isolated tests.
BEGIN;
CREATE TABLE restoration_private.invite_admin_delegates (
 auth_user_id uuid PRIMARY KEY REFERENCES restoration_private.principals(auth_user_id) ON DELETE CASCADE,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE restoration_private.invite_admin_delegate_audit (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, actor_auth_id uuid NOT NULL,
 target_auth_id uuid NOT NULL, enabled boolean NOT NULL, happened_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE restoration_private.invite_admin_delegates ENABLE ROW LEVEL SECURITY;
ALTER TABLE restoration_private.invite_admin_delegate_audit ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON restoration_private.invite_admin_delegates,restoration_private.invite_admin_delegate_audit FROM PUBLIC,anon,authenticated;

CREATE FUNCTION restoration_private.fm_store_eligible(p_store text)
RETURNS boolean LANGUAGE sql STABLE SET search_path TO '' AS $$
 SELECT EXISTS(SELECT 1 FROM public.stores s WHERE s.id=p_store AND
  (s.division='FM事業部' OR EXISTS(SELECT 1 FROM public.cleaning_masters m WHERE m.store_id=s.id)));
$$;
REVOKE ALL ON FUNCTION restoration_private.fm_store_eligible(text) FROM PUBLIC,anon,authenticated;

CREATE OR REPLACE FUNCTION restoration_private.effective_sales_view(p_store text, p_feature text)
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
 SELECT (p_feature='routes' AND restoration_private.schedule_store_allowed(p_store,'read') AND EXISTS (
   SELECT 1 FROM public.schedule_depts d
   WHERE (d.store_id=p_store OR coalesce(d.linked_store_ids,'[]'::jsonb) ? p_store)
     AND restoration_private.schedule_dept_allowed(d.id,'read')
 )) OR (restoration_private.sales_allowed(p_store,p_feature,'read') AND (
   p_feature <> 'schedule_lookup' OR (
     restoration_private.schedule_store_allowed(p_store,'read') AND EXISTS (
       SELECT 1 FROM public.schedule_depts d
       WHERE (d.store_id=p_store OR coalesce(d.linked_store_ids,'[]'::jsonb) ? p_store)
         AND restoration_private.schedule_dept_allowed(d.id,'read')
     )
   )
 ));
$function$
;
CREATE OR REPLACE FUNCTION restoration_private.access_context()
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
DECLARE result jsonb; feature text;
BEGIN
 IF NOT restoration_private.subject_active() THEN
   RAISE EXCEPTION 'Application access is not active' USING ERRCODE='42501';
 END IF;
 SELECT jsonb_build_object(
   'profile', jsonb_build_object('id',coalesce(p.legacy_user_id,p.auth_user_id::text),'auth_user_id',p.auth_user_id,
     'name',p.name,'role',p.role,'divisions',to_jsonb(p.divisions),'store_id',p.primary_store_id,
     'store_ids',coalesce((SELECT jsonb_agg(a.store_id ORDER BY a.store_id)
        FROM restoration_private.store_assignments a WHERE a.auth_user_id=p.auth_user_id),'[]'::jsonb)),
   'access_admin', jsonb_build_object('can_manage_access',p.can_manage_access),
   'schedule', jsonb_build_object(
     'view_store_ids',coalesce((SELECT jsonb_agg(g.store_id ORDER BY g.store_id) FROM restoration_private.schedule_store_grants g WHERE g.auth_user_id=p.auth_user_id AND g.can_view),'[]'::jsonb),
     'edit_store_ids',coalesce((SELECT jsonb_agg(g.store_id ORDER BY g.store_id) FROM restoration_private.schedule_store_grants g JOIN restoration_private.schedule_store_assignments a USING(auth_user_id,store_id) WHERE g.auth_user_id=p.auth_user_id AND g.can_edit AND g.can_view),'[]'::jsonb),
     'view_dept_ids',coalesce((SELECT jsonb_agg(g.dept_id ORDER BY g.dept_id) FROM restoration_private.schedule_dept_grants g WHERE g.auth_user_id=p.auth_user_id AND g.can_view),'[]'::jsonb),
     'edit_dept_ids',coalesce((SELECT jsonb_agg(g.dept_id ORDER BY g.dept_id) FROM restoration_private.schedule_dept_grants g JOIN restoration_private.dept_assignments a USING(auth_user_id,dept_id) WHERE g.auth_user_id=p.auth_user_id AND g.can_edit AND g.can_view),'[]'::jsonb)),
   'sales', jsonb_build_object(
     'view_store_ids',coalesce((SELECT jsonb_agg(x.store_id ORDER BY x.store_id) FROM (SELECT DISTINCT g.store_id FROM restoration_private.sales_grants g WHERE g.auth_user_id=p.auth_user_id AND g.can_view AND restoration_private.effective_sales_view(g.store_id,g.feature)) x),'[]'::jsonb),
     'edit_store_ids',coalesce((SELECT jsonb_agg(x.store_id ORDER BY x.store_id) FROM (SELECT DISTINCT g.store_id FROM restoration_private.sales_grants g JOIN restoration_private.store_assignments a USING(auth_user_id,store_id) WHERE g.auth_user_id=p.auth_user_id AND g.can_edit AND g.can_view) x),'[]'::jsonb),
     'can_manage_settings',p.can_manage_settings,
     'feature_scopes',coalesce((SELECT jsonb_object_agg(x.feature,x.scopes) FROM (
       SELECT f.feature,jsonb_build_object(
         'view_store_ids',coalesce((SELECT jsonb_agg(g.store_id ORDER BY g.store_id) FROM restoration_private.sales_grants g WHERE g.auth_user_id=p.auth_user_id AND g.feature=f.feature AND g.can_view AND restoration_private.effective_sales_view(g.store_id,g.feature)),'[]'::jsonb),
         'edit_store_ids',coalesce((SELECT jsonb_agg(g.store_id ORDER BY g.store_id) FROM restoration_private.sales_grants g JOIN restoration_private.store_assignments a USING(auth_user_id,store_id) WHERE g.auth_user_id=p.auth_user_id AND g.feature=f.feature AND g.can_edit AND g.can_view),'[]'::jsonb)) scopes
       FROM (VALUES ('daily'),('monthly'),('cleaning'),('sales_overrides'),('schedule_lookup'),('routes'),('budgets')) f(feature)
     ) x),'{}'::jsonb))
 ) INTO result FROM restoration_private.principals p WHERE p.auth_user_id=auth.uid();
 result:=jsonb_set(result,'{access_admin,can_manage_access}','false');
 result:=jsonb_set(result,'{sales,can_manage_settings}',to_jsonb(restoration_private.owner_settings_allowed()));
 FOREACH feature IN ARRAY ARRAY['sales_overrides','routes','budgets','schedule_lookup'] LOOP
  result:=jsonb_set(result,ARRAY['sales','feature_scopes',feature,'edit_store_ids'],'[]');
 END LOOP;
 result:=jsonb_set(result,'{sales,feature_scopes,routes,view_store_ids}',coalesce((SELECT jsonb_agg(s.id ORDER BY s.id) FROM public.stores s WHERE restoration_private.effective_sales_view(s.id,'routes')),'[]'::jsonb));
 result:=jsonb_set(result,'{sales,edit_store_ids}',coalesce((SELECT jsonb_agg(DISTINCT v) FROM
 jsonb_array_elements((result#>'{sales,feature_scopes,daily,edit_store_ids}') || (result#>'{sales,feature_scopes,monthly,edit_store_ids}') || (result#>'{sales,feature_scopes,cleaning,edit_store_ids}')) v),'[]'::jsonb));
 RETURN result;
END $function$
;
CREATE OR REPLACE FUNCTION restoration_private.owner_admin_action(p_action text, p_input jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
DECLARE
 actor uuid := auth.uid(); i restoration_private.owner_admin_invites%ROWTYPE;
 matching uuid; mail text; label text; rev integer; k text;
 sv text[]; se text[]; pv text[]; pe text[]; dv text[]; de text[];
 allow_keys text[];
 is_owner boolean; target uuid; v_enabled boolean; v_expected boolean; current_delegate boolean;
BEGIN
 PERFORM pg_catalog.pg_advisory_xact_lock(781923,1);
 PERFORM 1 FROM restoration_private.release_state WHERE singleton FOR SHARE;
 PERFORM 1 FROM restoration_private.principals WHERE auth_user_id=actor FOR SHARE;
 SELECT EXISTS(SELECT 1 FROM restoration_private.owner_admin_control c WHERE c.singleton AND c.enabled AND c.owner_auth_id=actor) INTO is_owner;
 IF restoration_private.subject_active() IS NOT TRUE OR NOT EXISTS(SELECT 1 FROM restoration_private.owner_admin_control WHERE singleton AND owner_admin_control.enabled)
 OR (NOT is_owner AND NOT EXISTS(SELECT 1 FROM restoration_private.invite_admin_delegates WHERE auth_user_id=actor))
 THEN RAISE EXCEPTION 'Invite administration only' USING ERRCODE='42501'; END IF;
 IF jsonb_typeof(p_input) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Invalid request' USING ERRCODE='22023'; END IF;
 IF p_action='set_delegate' THEN
  IF NOT is_owner THEN RAISE EXCEPTION 'Owner only' USING ERRCODE='42501'; END IF;
  IF (p_input-ARRAY['target_id','enabled','expected'])<>'{}'::jsonb OR
   jsonb_typeof(p_input->'enabled') IS DISTINCT FROM 'boolean' OR jsonb_typeof(p_input->'expected') IS DISTINCT FROM 'boolean'
   THEN RAISE EXCEPTION 'Invalid delegate request' USING ERRCODE='22023'; END IF;
  target:=(p_input->>'target_id')::uuid; v_enabled:=(p_input->>'enabled')::boolean; v_expected:=(p_input->>'expected')::boolean;
  IF target IS NULL OR target=actor OR (v_enabled AND NOT EXISTS(SELECT 1 FROM restoration_private.principals p JOIN auth.users u ON u.id=p.auth_user_id
    WHERE p.auth_user_id=target AND p.active AND u.email_confirmed_at IS NOT NULL AND NOT coalesce(u.is_anonymous,false) AND coalesce(u.banned_until<=now(),true)))
   THEN RAISE EXCEPTION 'Invalid delegate account' USING ERRCODE='42501'; END IF;
  SELECT EXISTS(SELECT 1 FROM restoration_private.invite_admin_delegates WHERE auth_user_id=target) INTO current_delegate;
  IF current_delegate IS DISTINCT FROM v_expected THEN RAISE EXCEPTION 'Delegate changed' USING ERRCODE='PT409'; END IF;
  IF v_enabled THEN INSERT INTO restoration_private.invite_admin_delegates(auth_user_id) VALUES(target) ON CONFLICT DO NOTHING;
  ELSE DELETE FROM restoration_private.invite_admin_delegates WHERE auth_user_id=target; END IF;
  INSERT INTO restoration_private.invite_admin_delegate_audit(actor_auth_id,target_auth_id,enabled) VALUES(actor,target,v_enabled);
  RETURN jsonb_build_object('enabled',v_enabled);
 END IF;
 IF p_action='list' AND p_input='{}'::jsonb THEN
  RETURN jsonb_build_object(
   'can_manage_delegates',is_owner,
   'admin_candidates',CASE WHEN is_owner THEN coalesce((SELECT jsonb_agg(jsonb_build_object(
    'id',p.auth_user_id,'name',p.name,'email',u.email,'is_invite_admin',EXISTS(SELECT 1 FROM restoration_private.invite_admin_delegates d WHERE d.auth_user_id=p.auth_user_id)) ORDER BY p.name,p.auth_user_id)
    FROM restoration_private.principals p JOIN auth.users u ON u.id=p.auth_user_id
    WHERE p.auth_user_id<>actor AND ((p.active AND u.email_confirmed_at IS NOT NULL AND NOT coalesce(u.is_anonymous,false) AND coalesce(u.banned_until<=now(),true))
       OR EXISTS(SELECT 1 FROM restoration_private.invite_admin_delegates d WHERE d.auth_user_id=p.auth_user_id))),'[]'::jsonb) ELSE '[]'::jsonb END,
   'stores',coalesce((SELECT jsonb_agg(jsonb_build_object('id',s.id,'name',s.name) ORDER BY s.name,s.id) FROM public.stores s),'[]'),
   'departments',coalesce((SELECT jsonb_agg(jsonb_build_object('id',d.id,'name',d.name) ORDER BY d.name,d.id) FROM public.schedule_depts d),'[]'),
   'people',coalesce((SELECT jsonb_agg(jsonb_build_object('email',x.email,'name',x.display_name,'state',x.state,'revision',x.revision,
    'awaiting_first_login',x.awaiting_first_login,
    'is_invite_admin',EXISTS(SELECT 1 FROM restoration_private.invite_admin_delegates d WHERE d.auth_user_id=x.target_auth_id),
    'can_approve',EXISTS(SELECT 1 FROM auth.users u WHERE lower(u.email)=x.email AND u.invited_at>=x.reserved_at
      AND NOT coalesce(u.is_anonymous,false) AND coalesce(u.banned_until<=now(),true)),
    'ready',EXISTS(SELECT 1 FROM auth.users u WHERE lower(u.email)=x.email AND u.invited_at>=x.reserved_at AND u.email_confirmed_at IS NOT NULL AND coalesce(u.banned_until<=now(),true)),
    'sales_view',coalesce((SELECT jsonb_agg(store_id ORDER BY store_id) FROM restoration_private.sales_grants g WHERE g.auth_user_id=x.target_auth_id AND g.feature='daily' AND g.can_view),'[]'),
    'sales_edit',coalesce((SELECT jsonb_agg(store_id ORDER BY store_id) FROM restoration_private.sales_grants g WHERE g.auth_user_id=x.target_auth_id AND g.feature='daily' AND g.can_edit),'[]'),
    'schedule_store_view',coalesce((SELECT jsonb_agg(store_id ORDER BY store_id) FROM restoration_private.schedule_store_grants g WHERE g.auth_user_id=x.target_auth_id AND g.can_view),'[]'),
    'schedule_store_edit',coalesce((SELECT jsonb_agg(store_id ORDER BY store_id) FROM restoration_private.schedule_store_grants g WHERE g.auth_user_id=x.target_auth_id AND g.can_edit),'[]'),
    'schedule_dept_view',coalesce((SELECT jsonb_agg(dept_id ORDER BY dept_id) FROM restoration_private.schedule_dept_grants g WHERE g.auth_user_id=x.target_auth_id AND g.can_view),'[]'),
    'schedule_dept_edit',coalesce((SELECT jsonb_agg(dept_id ORDER BY dept_id) FROM restoration_private.schedule_dept_grants g WHERE g.auth_user_id=x.target_auth_id AND g.can_edit),'[]')
   ) ORDER BY x.reserved_at DESC) FROM restoration_private.owner_admin_invites x),'[]'));
 END IF;
 mail:=lower(btrim(p_input->>'email'));
 IF mail IS NULL OR length(mail)>254 OR mail !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$' THEN
  RAISE EXCEPTION 'Invalid email' USING ERRCODE='22023';
 END IF;
 IF p_action='reserve_invite' THEN
  label:=btrim(p_input->>'name');
  IF (p_input-'email'-'name')<>'{}'::jsonb OR label IS NULL OR char_length(label) NOT BETWEEN 1 AND 80
   OR label ~ '[[:cntrl:]]' THEN RAISE EXCEPTION 'Invalid invitation' USING ERRCODE='22023'; END IF;
  IF EXISTS(SELECT 1 FROM auth.users u WHERE lower(u.email)=mail) THEN
   RAISE EXCEPTION 'Existing account needs separate verification' USING ERRCODE='PT409';
  END IF;
  INSERT INTO restoration_private.owner_admin_invites(email,display_name) VALUES(mail,label) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'Invitation already reserved; do not resend automatically' USING ERRCODE='PT409'; END IF;
  RETURN jsonb_build_object('reserved',true);
 END IF;
 IF p_action IS NULL OR p_action NOT IN ('save','revoke') OR coalesce(p_input->>'revision','') !~ '^(0|[1-9][0-9]{0,8})$' THEN
  RAISE EXCEPTION 'Invalid action or revision' USING ERRCODE='22023';
 END IF;
 rev:=(p_input->>'revision')::integer;
 SELECT * INTO i FROM restoration_private.owner_admin_invites x WHERE x.email=mail FOR UPDATE;
 IF NOT FOUND OR i.revision<>rev OR i.state='revoked' THEN
  RAISE EXCEPTION 'Reload before saving' USING ERRCODE='PT409'; END IF;
 IF i.target_auth_id=actor OR EXISTS(SELECT 1 FROM restoration_private.owner_admin_control c WHERE c.owner_auth_id=i.target_auth_id)
 OR (NOT is_owner AND EXISTS(SELECT 1 FROM restoration_private.invite_admin_delegates d WHERE d.auth_user_id=i.target_auth_id))
 THEN RAISE EXCEPTION 'Protected account' USING ERRCODE='42501'; END IF;
 IF p_action='revoke' THEN
  IF EXISTS(SELECT 1 FROM restoration_private.invite_admin_delegates d WHERE d.auth_user_id=i.target_auth_id)
  THEN RAISE EXCEPTION 'Remove invite administrator first' USING ERRCODE='42501'; END IF;
  IF (p_input-'email'-'revision')<>'{}'::jsonb THEN RAISE EXCEPTION 'Invalid revoke' USING ERRCODE='22023'; END IF;
  IF i.target_auth_id=actor THEN RAISE EXCEPTION 'Cannot change the owner' USING ERRCODE='42501'; END IF;
  UPDATE restoration_private.principals SET active=false,access_revision=access_revision+1
   WHERE auth_user_id=i.target_auth_id AND NOT can_manage_access AND NOT can_manage_settings AND role='general';
  IF i.target_auth_id IS NOT NULL AND NOT FOUND THEN RAISE EXCEPTION 'Cannot change protected account' USING ERRCODE='42501'; END IF;
  UPDATE restoration_private.owner_admin_invites SET state='revoked',revision=revision+1,awaiting_first_login=false WHERE email=mail;
  INSERT INTO restoration_private.owner_admin_audit(actor_auth_id,target_auth_id,action,revision) VALUES(actor,i.target_auth_id,'revoke',rev+1);
  RETURN jsonb_build_object('state','revoked','revision',rev+1);
 END IF;
 allow_keys:=ARRAY['sales_view','sales_edit','schedule_store_view','schedule_store_edit','schedule_dept_view','schedule_dept_edit'];
 IF (p_input-(allow_keys||ARRAY['email','revision']))<>'{}'::jsonb THEN RAISE EXCEPTION 'Unknown fields' USING ERRCODE='22023'; END IF;
 FOREACH k IN ARRAY allow_keys LOOP
  IF jsonb_typeof(p_input->k) IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'All scope fields are required' USING ERRCODE='22023'; END IF;
  IF jsonb_array_length(p_input->k)>100 OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_input->k) a WHERE jsonb_typeof(a)<>'string') THEN
   RAISE EXCEPTION 'Invalid scope' USING ERRCODE='22023'; END IF;
 END LOOP;
 sv:=ARRAY(SELECT jsonb_array_elements_text(p_input->'sales_view'));
 se:=ARRAY(SELECT jsonb_array_elements_text(p_input->'sales_edit'));
 pv:=ARRAY(SELECT jsonb_array_elements_text(p_input->'schedule_store_view'));
 pe:=ARRAY(SELECT jsonb_array_elements_text(p_input->'schedule_store_edit'));
 dv:=ARRAY(SELECT jsonb_array_elements_text(p_input->'schedule_dept_view'));
 de:=ARRAY(SELECT jsonb_array_elements_text(p_input->'schedule_dept_edit'));
 IF NOT se<@sv OR NOT pe<@pv OR NOT de<@dv OR cardinality(sv||pv||dv)=0 THEN
  RAISE EXCEPTION 'Editing needs viewing, and at least one view scope is required' USING ERRCODE='22023';
 END IF;
 PERFORM 1 FROM public.stores WHERE id=ANY(sv||pv) ORDER BY id FOR SHARE;
 PERFORM 1 FROM public.schedule_depts WHERE id=ANY(dv) ORDER BY id FOR SHARE;
 IF EXISTS(SELECT 1 FROM unnest(sv||se||pv||pe) x WHERE NOT EXISTS (SELECT 1 FROM public.stores s WHERE s.id=x))
  OR EXISTS(SELECT 1 FROM unnest(dv||de) x WHERE NOT EXISTS (SELECT 1 FROM public.schedule_depts d WHERE d.id=x))
  OR EXISTS(SELECT 1 FROM unnest(allow_keys) key WHERE jsonb_array_length(p_input->key)<>(SELECT count(DISTINCT value) FROM jsonb_array_elements_text(p_input->key))) THEN
  RAISE EXCEPTION 'Unknown or duplicate scope' USING ERRCODE='22023';
 END IF;
 IF EXISTS(SELECT 1 FROM unnest(pv) s WHERE NOT EXISTS(SELECT 1 FROM public.schedule_depts d
  WHERE d.id=ANY(dv) AND (d.store_id=s OR coalesce(d.linked_store_ids,'[]'::jsonb) ? s))) THEN
   RAISE EXCEPTION 'A scheduled store needs a matching readable department' USING ERRCODE='22023'; END IF;
 SELECT u.id INTO STRICT matching FROM auth.users u WHERE lower(u.email)=mail AND u.invited_at>=i.reserved_at
  AND NOT coalesce(u.is_anonymous,false) AND coalesce(u.banned_until<=now(),true) FOR SHARE;
 IF matching=actor OR (i.target_auth_id IS NOT NULL AND matching<>i.target_auth_id) THEN
   RAISE EXCEPTION 'Protected or changed account' USING ERRCODE='42501';
 END IF;
 IF i.state='pending' THEN
  INSERT INTO restoration_private.principals(auth_user_id,legacy_user_id,name,role,primary_store_id,active,can_manage_settings,can_manage_access)
  VALUES(matching,NULL,i.display_name,'general',coalesce(sv[1],pv[1]),false,false,false);
 ELSE
  UPDATE restoration_private.principals SET primary_store_id=coalesce(sv[1],pv[1]),access_revision=access_revision+1
   WHERE auth_user_id=matching AND (active OR i.awaiting_first_login) AND role='general' AND NOT can_manage_access AND NOT can_manage_settings;
  IF NOT FOUND THEN RAISE EXCEPTION 'Cannot change protected account' USING ERRCODE='42501'; END IF;
 END IF;
 -- Retain existing access metadata, but disable any scopes no longer selected.
 -- Assignment history is not itself a permission: the deployed policies require
 -- can_view for reads, plus can_edit and a matching assignment for writes.
 UPDATE restoration_private.sales_grants SET can_view=false,can_edit=false
  WHERE auth_user_id=matching AND feature IN ('daily','monthly','cleaning')
    AND NOT (store_id=ANY(sv)) AND (can_view OR can_edit);
 UPDATE restoration_private.schedule_store_grants SET can_view=false,can_edit=false
  WHERE auth_user_id=matching AND NOT (store_id=ANY(pv)) AND (can_view OR can_edit);
 UPDATE restoration_private.schedule_dept_grants SET can_view=false,can_edit=false
  WHERE auth_user_id=matching AND NOT (dept_id=ANY(dv)) AND (can_view OR can_edit);
 INSERT INTO restoration_private.store_assignments(auth_user_id,store_id)
   SELECT matching,s FROM unnest(se) s ON CONFLICT(auth_user_id,store_id) DO NOTHING;
 INSERT INTO restoration_private.sales_grants(auth_user_id,store_id,feature,can_view,can_edit)
   SELECT matching,s,f,true,s=ANY(se) FROM unnest(sv) s CROSS JOIN (VALUES('daily'),('monthly')) features(f)
   ON CONFLICT(auth_user_id,store_id,feature) DO UPDATE SET can_view=EXCLUDED.can_view,can_edit=EXCLUDED.can_edit;
 -- FM follows the authorized sales stores, limited to stores with FM operations.
 UPDATE restoration_private.sales_grants SET can_view=false,can_edit=false
 WHERE auth_user_id=matching AND feature='cleaning' AND NOT restoration_private.fm_store_eligible(store_id);
 INSERT INTO restoration_private.sales_grants(auth_user_id,store_id,feature,can_view,can_edit)
 SELECT matching,s,'cleaning',true,s=ANY(se) FROM unnest(sv) s WHERE restoration_private.fm_store_eligible(s)
 ON CONFLICT(auth_user_id,store_id,feature) DO UPDATE SET can_view=EXCLUDED.can_view,can_edit=EXCLUDED.can_edit;
 INSERT INTO restoration_private.schedule_store_assignments(auth_user_id,store_id)
   SELECT matching,s FROM unnest(pe) s ON CONFLICT(auth_user_id,store_id) DO NOTHING;
 INSERT INTO restoration_private.dept_assignments(auth_user_id,dept_id)
   SELECT matching,s FROM unnest(de) s ON CONFLICT(auth_user_id,dept_id) DO NOTHING;
 INSERT INTO restoration_private.schedule_store_grants(auth_user_id,store_id,can_view,can_edit)
   SELECT matching,s,true,s=ANY(pe) FROM unnest(pv) s
   ON CONFLICT(auth_user_id,store_id) DO UPDATE SET can_view=EXCLUDED.can_view,can_edit=EXCLUDED.can_edit;
 INSERT INTO restoration_private.schedule_dept_grants(auth_user_id,dept_id,can_view,can_edit)
   SELECT matching,s,true,s=ANY(de) FROM unnest(dv) s
   ON CONFLICT(auth_user_id,dept_id) DO UPDATE SET can_view=EXCLUDED.can_view,can_edit=EXCLUDED.can_edit;
 UPDATE restoration_private.owner_admin_invites SET state='approved',target_auth_id=matching,revision=revision+1, awaiting_first_login=(i.state='pending' OR i.awaiting_first_login) WHERE email=mail;
 INSERT INTO restoration_private.owner_admin_audit(actor_auth_id,target_auth_id,action,revision,scope_change)
 VALUES(actor,matching,CASE WHEN i.state='pending' THEN 'approve' ELSE 'change_scope' END,rev+1,p_input-'email'-'revision');
 RETURN jsonb_build_object('state','approved','revision',rev+1);
EXCEPTION WHEN no_data_found OR too_many_rows THEN
 RAISE EXCEPTION 'No eligible account was created by this invitation' USING ERRCODE='PT409';
END
$function$
;
-- Backfill only from the existing authorized daily feature; no new store assignments.
INSERT INTO restoration_private.sales_grants(auth_user_id,store_id,feature,can_view,can_edit)
 SELECT auth_user_id,store_id,'cleaning',can_view,can_edit FROM restoration_private.sales_grants
 WHERE feature='daily' AND can_view AND restoration_private.fm_store_eligible(store_id)
 ON CONFLICT(auth_user_id,store_id,feature) DO NOTHING;

-- Scoped transactional FM monthly input, not a grant of direct master/table mutation.
CREATE FUNCTION restoration_private.cleaning_monthly_save(p_rows jsonb,p_expected jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path TO '' AS $$
DECLARE
 idx integer; rec public.cleaning_monthly%ROWTYPE; old public.cleaning_monthly%ROWTYPE;
 saved public.cleaning_monthly%ROWTYPE; item jsonb; expected jsonb;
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
  OR NOT EXISTS(SELECT 1 FROM public.cleaning_masters m WHERE m.id=rec.master_id AND m.store_id=rec.store_id AND m.active IS DISTINCT FROM false)
  THEN RAISE EXCEPTION 'Invalid or unauthorized FM input' USING ERRCODE='42501'; END IF;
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
    unit_price_override=rec.unit_price_override WHERE id=rec.id RETURNING * INTO saved;
  ELSE
   IF expected IS DISTINCT FROM 'null'::jsonb OR EXISTS(SELECT 1 FROM public.cleaning_monthly WHERE id=rec.id)
   THEN RAISE EXCEPTION 'Monthly record changed' USING ERRCODE='PT409'; END IF;
   INSERT INTO public.cleaning_monthly(id,master_id,store_id,month,count,amount_override,note,unit_price_override)
   VALUES(rec.id,rec.master_id,rec.store_id,rec.month,rec.count,rec.amount_override,rec.note,rec.unit_price_override) RETURNING * INTO saved;
  END IF;
  result:=result||jsonb_build_array(to_jsonb(saved));
 END LOOP;
 RETURN result;
END $$;
REVOKE ALL ON FUNCTION restoration_private.cleaning_monthly_save(jsonb,jsonb) FROM PUBLIC,anon;
GRANT EXECUTE ON FUNCTION restoration_private.cleaning_monthly_save(jsonb,jsonb) TO authenticated;
CREATE FUNCTION public.app_cleaning_monthly_save(p_rows jsonb,p_expected jsonb)
RETURNS jsonb LANGUAGE sql SECURITY INVOKER SET search_path TO '' AS $$
 SELECT restoration_private.cleaning_monthly_save(p_rows,p_expected);
$$;
REVOKE ALL ON FUNCTION public.app_cleaning_monthly_save(jsonb,jsonb) FROM PUBLIC,anon;
GRANT EXECUTE ON FUNCTION public.app_cleaning_monthly_save(jsonb,jsonb) TO authenticated;
COMMIT;
