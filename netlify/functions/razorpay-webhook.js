const crypto = require('crypto');
const { createClient } = require('@supabase/supabase-js');

function resp(statusCode, body) {
  return {
    statusCode,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  };
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') return resp(405, { error: 'Method not allowed' });

  const SUPABASE_URL = process.env.SUPABASE_URL;
  const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
  const WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET;

  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY || !WEBHOOK_SECRET) {
    return resp(500, { error: 'Webhook environment not configured' });
  }

  try {
    const signature = event.headers['x-razorpay-signature'] || event.headers['X-Razorpay-Signature'] || '';
    const rawBody = event.body || '';
    const expected = crypto.createHmac('sha256', WEBHOOK_SECRET).update(rawBody).digest('hex');

    if (!safeEqual(expected, signature)) {
      return resp(400, { error: 'Invalid webhook signature' });
    }

    const payload = JSON.parse(rawBody);
    const evt = payload.event;
    const paymentEntity = payload.payload?.payment?.entity;
    const orderEntity = payload.payload?.order?.entity;
    const orderId = paymentEntity?.order_id || orderEntity?.id;
    const paymentId = paymentEntity?.id || null;

    if (!orderId) return resp(200, { received: true, ignored: 'no order_id' });

    const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
      auth: { persistSession: false, autoRefreshToken: false }
    });

    const { data: purchase } = await supabase
      .from('purchases')
      .select('id, plan_id, status')
      .eq('razorpay_order_id', orderId)
      .maybeSingle();

    if (!purchase) return resp(200, { received: true, ignored: 'purchase not found' });

    if (evt === 'payment.captured' || evt === 'order.paid') {
      if (purchase.status !== 'paid') {
        const { data: plan } = await supabase
          .from('plans')
          .select('validity_days')
          .eq('id', purchase.plan_id)
          .maybeSingle();

        let expiresAt = null;
        if (plan && plan.validity_days && plan.validity_days > 0) {
          expiresAt = new Date(Date.now() + plan.validity_days * 24 * 60 * 60 * 1000).toISOString();
        }

        await supabase
          .from('purchases')
          .update({
            status: 'paid',
            razorpay_payment_id: paymentId || undefined,
            expires_at: expiresAt
          })
          .eq('id', purchase.id);
      }
    } else if (evt === 'payment.failed' && purchase.status === 'pending') {
      await supabase.from('purchases').update({ status: 'failed' }).eq('id', purchase.id);
    } else if (evt === 'refund.processed') {
      await supabase.from('purchases').update({ status: 'refunded' }).eq('id', purchase.id);
    }

    return resp(200, { received: true });
  } catch (err) {
    return resp(500, { error: 'Webhook processing error' });
  }
};
