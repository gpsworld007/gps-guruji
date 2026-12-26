const crypto = require('crypto');
const { createClient } = require('@supabase/supabase-js');

const CORS_HEADERS = {
  'Content-Type': 'application/json',
  'Cache-Control': 'no-store'
};

function resp(statusCode, body) {
  return { statusCode, headers: CORS_HEADERS, body: JSON.stringify(body) };
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

exports.handler = async (event) => {
  if (event.httpMethod === 'OPTIONS') return resp(200, { ok: true });
  if (event.httpMethod !== 'POST') return resp(405, { error: 'Method not allowed' });

  const SUPABASE_URL = process.env.SUPABASE_URL;
  const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
  const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET;

  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY || !RAZORPAY_KEY_SECRET) {
    return resp(500, { error: 'Server environment variables are not configured' });
  }

  try {
    const authHeader = event.headers.authorization || event.headers.Authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!token) return resp(401, { error: 'Unauthorized' });

    const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
      auth: { persistSession: false, autoRefreshToken: false }
    });

    const { data: userData, error: authError } = await supabase.auth.getUser(token);
    if (authError || !userData || !userData.user) {
      return resp(401, { error: 'Invalid or expired session' });
    }
    const user = userData.user;

    const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = JSON.parse(event.body || '{}');
    if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
      return resp(400, { error: 'Missing Razorpay verification fields' });
    }

    const expectedSig = crypto
      .createHmac('sha256', RAZORPAY_KEY_SECRET)
      .update(`${razorpay_order_id}|${razorpay_payment_id}`)
      .digest('hex');

    if (!safeEqual(expectedSig, razorpay_signature)) {
      return resp(400, { error: 'Payment signature verification failed' });
    }

    const { data: purchase, error: pErr } = await supabase
      .from('purchases')
      .select('id, user_id, plan_id, status, expires_at')
      .eq('razorpay_order_id', razorpay_order_id)
      .eq('user_id', user.id)
      .maybeSingle();

    if (pErr || !purchase) {
      return resp(404, { error: 'Order record not found for this user' });
    }

    if (purchase.status === 'paid') {
      return resp(200, { verified: true, plan_id: purchase.plan_id, expires_at: purchase.expires_at });
    }

    const { data: plan } = await supabase
      .from('plans')
      .select('validity_days, slug, title_hi, title_en')
      .eq('id', purchase.plan_id)
      .maybeSingle();

    let expiresAt = null;
    if (plan && plan.validity_days && plan.validity_days > 0) {
      expiresAt = new Date(Date.now() + plan.validity_days * 24 * 60 * 60 * 1000).toISOString();
    }

    const { error: updErr } = await supabase
      .from('purchases')
      .update({
        status: 'paid',
        razorpay_payment_id,
        expires_at: expiresAt
      })
      .eq('id', purchase.id);

    if (updErr) {
      return resp(500, { error: 'Failed to activate purchase in database' });
    }

    return resp(200, {
      verified: true,
      plan_id: purchase.plan_id,
      plan_slug: plan?.slug || '',
      expires_at: expiresAt
    });
  } catch (err) {
    return resp(500, { error: 'Unexpected error during payment verification' });
  }
};
