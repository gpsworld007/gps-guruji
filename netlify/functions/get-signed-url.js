const { createClient } = require('@supabase/supabase-js');

const CORS_HEADERS = {
  'Content-Type': 'application/json',
  'Cache-Control': 'no-store'
};

function resp(statusCode, body) {
  return { statusCode, headers: CORS_HEADERS, body: JSON.stringify(body) };
}

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return resp(200, { ok: true });
  if (event.httpMethod !== 'POST') return resp(405, { error: 'Method not allowed' });

  const SUPABASE_URL = process.env.SUPABASE_URL;
  const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
    return resp(500, { error: 'Server environment variables not configured' });
  }

  try {
    const { item_type, item_id } = JSON.parse(event.body || '{}');
    if (!['test', 'pdf'].includes(item_type) || !item_id) {
      return resp(400, { error: 'Valid item_type (test|pdf) and item_id are required' });
    }

    const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
      auth: { persistSession: false, autoRefreshToken: false }
    });

    const table = item_type === 'test' ? 'tests' : 'pdfs';
    const { data: item, error: itemErr } = await supabase
      .from(table)
      .select('id, section_id, plan_id, is_free, is_published, storage_bucket, storage_path')
      .eq('id', item_id)
      .maybeSingle();

    if (itemErr || !item) return resp(404, { error: 'Content not found' });

    const authHeader = event.headers.authorization || event.headers.Authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    let user = null;
    let isAdmin = false;

    if (token) {
      const { data: uData } = await supabase.auth.getUser(token);
      if (uData && uData.user) {
        user = uData.user;
        const { data: prof } = await supabase
          .from('profiles')
          .select('role')
          .eq('id', user.id)
          .maybeSingle();
        isAdmin = prof?.role === 'admin';
      }
    }

    if (!item.is_published && !isAdmin) {
      return resp(404, { error: 'Content not published' });
    }

    if (!item.is_free && !isAdmin) {
      if (!user) return resp(401, { error: 'Login required to access paid content' });

      const { data: purchases } = await supabase
        .from('purchases')
        .select('plan_id, expires_at, plans(id, section_id, is_all_access, slug)')
        .eq('user_id', user.id)
        .eq('status', 'paid');

      const now = Date.now();
      const activePurchases = (purchases || []).filter((p) => {
        if (!p.expires_at) return true;
        return new Date(p.expires_at).getTime() > now;
      });

      const hasAccess = activePurchases.some((p) => {
        const pl = p.plans;
        if (!pl) return false;
        if (pl.is_all_access || pl.slug === 'pro299') return true;
        if (item.plan_id && pl.id === item.plan_id) return true;
        if (item_type === 'pdf' && pl.slug === 'mock199') return true;
        if (!item.plan_id && pl.section_id && pl.section_id === item.section_id) return true;
        return false;
      });

      if (!hasAccess) {
        return resp(403, { error: 'Active paid plan required to access this content' });
      }
    }

    if (item.storage_bucket === 'content-free') {
      const { data } = supabase.storage.from('content-free').getPublicUrl(item.storage_path);
      return resp(200, { url: data.publicUrl, expires_in: null });
    }

    const { data: signed, error: signErr } = await supabase.storage
      .from(item.storage_bucket)
      .createSignedUrl(item.storage_path, 60);

    if (signErr || !signed?.signedUrl) {
      return resp(500, { error: 'Could not generate secure access link' });
    }

    return resp(200, { url: signed.signedUrl, expires_in: 60 });
  } catch (err) {
    return resp(500, { error: 'Unexpected server error' });
  }
};
