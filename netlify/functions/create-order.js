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
  const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID;
  const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET;

  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY || !RAZORPAY_KEY_ID || !RAZORPAY_KEY_SECRET) {
    return resp(500, { error: 'Server environment variables are not configured' });
  }

  try {
    const authHeader = event.headers.authorization || event.headers.Authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!token) return resp(401, { error: 'Login required to purchase a plan' });

    const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
      auth: { persistSession: false, autoRefreshToken: false }
    });

    const { data: userData, error: authError } = await supabase.auth.getUser(token);
    if (authError || !userData || !userData.user) {
      return resp(401, { error: 'Invalid or expired session. Please login again.' });
    }
    const user = userData.user;

    const payload = JSON.parse(event.body || '{}');
    const planId = payload.plan_id ? String(payload.plan_id).trim() : '';
    const planSlug = payload.plan_slug ? String(payload.plan_slug).trim() : '';

    if (!planId && !planSlug) {
      return resp(400, { error: 'plan_id or plan_slug is required' });
    }

    let query = supabase.from('plans').select('*').eq('is_active', true);
    query = planId ? query.eq('id', planId) : query.eq('slug', planSlug);
    const { data: plan, error: planErr } = await query.maybeSingle();

    if (planErr || !plan) {
      return resp(404, { error: 'Selected plan is not active or does not exist' });
    }
    if (!plan.price_paise || plan.price_paise <= 0) {
      return resp(400, { error: 'Invalid plan price configured' });
    }

    const receipt = `gps_${Date.now()}_${user.id.slice(0, 6)}`;
    const basicAuth = Buffer.from(`${RAZORPAY_KEY_ID}:${RAZORPAY_KEY_SECRET}`).toString('base64');

    const rzpRes = await fetch('https://api.razorpay.com/v1/orders', {
      method: 'POST',
      headers: {
        'Authorization': `Basic ${basicAuth}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        amount: plan.price_paise,
        currency: 'INR',
        receipt,
        notes: {
          user_id: user.id,
          user_email: user.email || '',
          plan_id: plan.id,
          plan_slug: plan.slug
        }
      })
    });

    const rzpData = await rzpRes.json();
    if (!rzpRes.ok || !rzpData.id) {
      return resp(502, { error: rzpData.error?.description || 'Failed to create Razorpay order' });
    }

    const { error: insertErr } = await supabase.from('purchases').insert({
      user_id: user.id,
      plan_id: plan.id,
      razorpay_order_id: rzpData.id,
      amount_paise: plan.price_paise,
      currency: 'INR',
      status: 'pending',
      granted_by: 'razorpay'
    });

    if (insertErr) {
      return resp(500, { error: 'Failed to record pending order' });
    }

    return resp(200, {
      order_id: rzpData.id,
      amount_paise: plan.price_paise,
      currency: 'INR',
      key_id: RAZORPAY_KEY_ID,
      plan_id: plan.id,
      plan_slug: plan.slug,
      plan_title: plan.title_hi || plan.title_en
    });
  } catch (err) {
    return resp(500, { error: 'Unexpected server error while creating order' });
  }
};
