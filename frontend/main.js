/* ==============================================================
   NEXUS Enterprise v2 · Main App Script · 80 Features
   SPA router · API layer · State · All interactive systems
   ============================================================== */
const API = 'http://localhost:5000/api';
const WS = 'http://localhost:5000';
let state = {
  token: localStorage.getItem('nexus_token') || null,
  user: null, theme: localStorage.getItem('nexus_theme') || 'dark',
  cart: { items: [], saved: [], subtotal: 0 },
  couponDiscount: 0, couponCode: null, couponData: null,
  compare: JSON.parse(localStorage.getItem('nexus_compare') || '[]'),
  batteryMode: localStorage.getItem('nexus_battery') === 'true',
  locale: 'en', currency: 'USD',
  notifCount: 0, wsConnected: false,
};
const $ = (s, p = document) => p.querySelector(s);
const $$ = (s, p = document) => [...p.querySelectorAll(s)];
const translations = {
  en: { shop:'Shop',cart:'Cart',wishlist:'Wishlist',contact:'Contact',signin:'Sign In',logout:'Logout',search:'Search products...' },
  ar: { shop:'المتجر',cart:'السلة',wishlist:'المفضلة',contact:'اتصل بنا',signin:'تسجيل الدخول',logout:'تسجيل الخروج',search:'ابحث عن منتجات...' }
};
let revenueChart = null; let chatSocket = null;

// ─── Toast ───────────────────────────────────────────────────
function toast(msg, type = 'info', dur = 3500) {
  const c = $('#toastContainer');
  const t = document.createElement('div');
  t.className = `toast toast--${type}`; t.textContent = msg;
  c.appendChild(t);
  setTimeout(() => { t.classList.add('removing'); setTimeout(() => t.remove(), 300); }, dur);
}

// ─── API ─────────────────────────────────────────────────────
async function api(path, opts = {}) {
  const h = { 'Content-Type': 'application/json' };
  if (state.token) h['Authorization'] = `Bearer ${state.token}`;
  const cfg = { headers: h, ...opts };
  if (cfg.body && typeof cfg.body === 'object' && !(cfg.body instanceof FormData)) cfg.body = JSON.stringify(cfg.body);
  try {
    const res = await fetch(`${API}${path}`, cfg);
    const d = await res.json();
    if (!res.ok) throw new Error(d.error || `HTTP ${res.status}`);
    return d;
  } catch (e) {
    if (e.message.includes('Failed to fetch') || e.message.includes('NetworkError')) throw new Error('Server unreachable. Start the backend.');
    throw e;
  }
}

// ─── Theme ───────────────────────────────────────────────────
function applyTheme(t) {
  document.documentElement.setAttribute('data-theme', t);
  state.theme = t;
  localStorage.setItem('nexus_theme', t);
  const btn = $('#themeToggle');
  btn.textContent = t === 'dark' ? '🌙' : '☀️';
}
function toggleTheme() { applyTheme(state.theme === 'dark' ? 'light' : 'dark'); }

// ─── Battery Saver (Feature 78) ─────────────────────────────
function toggleBattery() {
  state.batteryMode = !state.batteryMode;
  localStorage.setItem('nexus_battery', state.batteryMode);
  document.body.classList.toggle('battery-mode', state.batteryMode);
  $('#batterySaver').classList.toggle('active', state.batteryMode);
}

// ─── i18n (Feature 76) ──────────────────────────────────────
function setLocale(loc) {
  state.locale = loc;
  localStorage.setItem('nexus_locale', loc);
  const t = translations[loc] || translations.en;
  document.documentElement.lang = loc;
  document.documentElement.dir = loc === 'ar' ? 'rtl' : 'ltr';
  $('#langSwitch').textContent = loc === 'ar' ? 'AR' : 'EN';
  const ph = $('#catalogSearch');
  if (ph) ph.placeholder = t.search;
}
function toggleLocale() { setLocale(state.locale === 'en' ? 'ar' : 'en'); }

// ─── Session ─────────────────────────────────────────────────
function setSession(token, user) {
  state.token = token; state.user = user;
  if (token) localStorage.setItem('nexus_token', token);
  else localStorage.removeItem('nexus_token');
  updateNav();
}
function updateNav() {
  const na = $('#navAuth'), nl = $('#navLogout'), nd = $('#navDashboard'), na2 = $('#navAdmin'), nb = $('#navCart'), nw = $('#navWishlist'), nn = $('#navNotif');
  const authed = !!state.user;
  na.style.display = authed ? 'none' : ''; nl.style.display = authed ? '' : 'none';
  nd.style.display = authed ? '' : 'none'; nw.style.display = authed ? '' : 'none';
  nb.style.display = authed ? '' : 'none'; nn.style.display = authed ? '' : 'none';
  na2.style.display = authed && state.user.role !== 'client' ? '' : 'none';
  $('#dashPoints').textContent = state.user ? `${state.user.loyalty_points || 0} pts` : '0 pts';
}
async function loadSession() {
  if (!state.token) return;
  try { state.user = await api('/auth/me'); updateNav(); loadCartCount(); loadNotifCount(); if (state.user.role !== 'client') loadAdminAnalytics(); }
  catch { setSession(null, null); }
}

// ─── Navigation (SPA) ───────────────────────────────────────
function navigate(page) {
  $$('.page-section').forEach(s => s.classList.remove('active'));
  $$('.nav-link').forEach(l => l.classList.remove('active'));
  const target = $(`#page-${page}`);
  if (target) target.classList.add('active');
  const link = $(`[data-nav="${page}"]`);
  if (link) link.classList.add('active');
  window.scrollTo({ top: 0, behavior: 'smooth' });
  if (page === 'catalog') loadCatalog();
  else if (page === 'cart') loadCart();
  else if (page === 'wishlist') loadWishlistPage();
  else if (page === 'dashboard' && state.user) loadDashboard();
  else if (page === 'admin' && state.user && state.user.role !== 'client') { loadAdminAnalytics(); checkLowStock(); }
  else if (page === 'notifications' && state.user) loadNotifications();
  else if (page === 'compare') renderCompare();
  else if (page === 'auth' && state.user) navigate('dashboard');
}

// ─── Password Strength ──────────────────────────────────────
function updatePwStrength() {
  const pw = $('#regPassword').value;
  const bar = $('#pwBar');
  const txt = $('#pwStrengthText');
  let s = 0;
  if (pw.length >= 8) s++; if (/[A-Z]/.test(pw)) s++; if (/[a-z]/.test(pw)) s++; if (/\d/.test(pw)) s++;
  const cfg = { 0: ['', '0', ''], 1: ['Weak', '25%', 'var(--danger)'], 2: ['Fair', '50%', 'var(--warning)'], 3: ['Good', '75%', 'var(--primary)'], 4: ['Strong', '100%', 'var(--accent)'] };
  const [l, w, c] = cfg[s] || cfg[0];
  bar.style.width = w; bar.style.background = c; txt.textContent = l;
}

// ─── Auth Forms ──────────────────────────────────────────────
function showAuthForm(f) {
  ['login','register','forgot','reset'].forEach(x => { $(`#auth${x.charAt(0).toUpperCase()+x.slice(1)}`).style.display = x === f ? '' : 'none'; });
  ['loginMsg','registerMsg','forgotMsg','resetMsg'].forEach(id => $(`#${id}`).textContent = '');
}
async function handleLogin(e) {
  e.preventDefault();
  const un = $('#loginUsername').value.trim(), pw = $('#loginPassword').value;
  const body = { username: un, password: pw };
  const t2fa = $('#login2faCode').value.trim();
  if (t2fa) body.totp_code = t2fa;
  try {
    const d = await api('/auth/login', { method: 'POST', body });
    if (d.require_2fa) { $('#login2fa').style.display = ''; $('#loginMsg').textContent = 'Enter 2FA code'; return; }
    setSession(d.token, d.user);
    toast('Welcome back, ' + d.user.username + '!', 'success');
    connectWebSocket();
    if (d.user.role !== 'client') navigate('admin'); else navigate('catalog');
    loadCartCount(); loadNotifCount();
  } catch (err) { $('#loginMsg').textContent = err.message; }
}
async function handleRegister(e) {
  e.preventDefault();
  const body = { username: $('#regUsername').value.trim(), email: $('#regEmail').value.trim(), password: $('#regPassword').value, ref: $('#regRef').value.trim().toUpperCase() };
  try {
    const d = await api('/auth/register', { method: 'POST', body });
    setSession(d.token, d.user);
    toast('Account created!', 'success');
    navigate('catalog');
  } catch (err) { $('#registerMsg').textContent = err.message; }
}
async function handleLogout() {
  try { await api('/auth/logout', { method: 'POST' }); } catch {}
  if (chatSocket) chatSocket.close();
  setSession(null, null); state.cart = { items: [], saved: [], subtotal: 0 };
  toast('Logged out', 'info'); navigate('catalog');
}
async function handleForgot(e) {
  e.preventDefault();
  try {
    const d = await api('/auth/forgot-password', { method: 'POST', body: { email: $('#forgotEmail').value.trim() } });
    $('#forgotMsg').textContent = d.message; if (d.dev_token) $('#forgotMsg').textContent += ' [Dev: ' + d.dev_token + ']';
  } catch (err) { $('#forgotMsg').textContent = err.message; }
}
async function handleReset(e) {
  e.preventDefault();
  try {
    const d = await api('/auth/reset-password', { method: 'POST', body: { token: $('#resetToken').value, password: $('#resetPassword').value } });
    $('#resetMsg').textContent = d.message; $('#resetMsg').style.color = 'var(--accent)';
    setTimeout(() => showAuthForm('login'), 2000);
  } catch (err) { $('#resetMsg').textContent = err.message; }
}

// Feature 75: Link hover prefetch
document.addEventListener('mouseenter', (e) => {
  const link = e.target.closest('[data-nav]');
  if (link && link.dataset.nav === 'catalog') {
    const lc = sessionStorage.getItem('catalog_loaded');
    if (!lc) { loadCatalog(); sessionStorage.setItem('catalog_loaded', '1'); }
  }
}, true);

// ─── Catalog ─────────────────────────────────────────────────
let catalogOffset = 0; const CATALOG_LIMIT = 12;
async function loadCatalog(append = false) {
  const grid = $('#productGrid');
  if (!append) { catalogOffset = 0; grid.innerHTML = '<div class="shimmer-grid" id="shimmerGrid"><div class="shimmer-card"></div><div class="shimmer-card"></div><div class="shimmer-card"></div><div class="shimmer-card"></div><div class="shimmer-card"></div><div class="shimmer-card"></div></div>'; }
  try {
    const p = new URLSearchParams();
    const q = $('#catalogSearch').value.trim();
    if (q) p.set('search', q);
    const cat = $('#catalogCategory').value;
    if (cat !== 'all') p.set('category', cat);
    p.set('sort', $('#catalogSort').value);
    const pr = $('#catalogPrice').value;
    if (pr !== 'all') { const [mn, mx] = pr.split('-'); p.set('min_price', mn); p.set('max_price', mx); }
    if ($('#catalogInStock').checked) p.set('in_stock', 'true');
    if ($('#catalogFeatured').checked) p.set('featured', 'true');
    p.set('limit', CATALOG_LIMIT); p.set('offset', catalogOffset);
    const products = await api('/products?' + p.toString());
    if (append) {
      grid.insertAdjacentHTML('beforeend', products.map(renderProductCard).join(''));
    } else {
      grid.innerHTML = products.length ? products.map(renderProductCard).join('') : '<div style="grid-column:1/-1;text-align:center;padding:40px;color:var(--text-secondary)">No products found.</div>';
    }
    catalogOffset += products.length;
    $('#catalogPagination').style.display = products.length === CATALOG_LIMIT ? '' : 'none';
    // Feature 48: Infinite scroll
    if (products.length === CATALOG_LIMIT) {
      const obs = new IntersectionObserver((entries) => {
        if (entries[0].isIntersecting) { obs.disconnect(); loadCatalog(true); }
      });
      const last = grid.lastElementChild;
      if (last) obs.observe(last);
    }
  } catch (err) {
    if (!append) grid.innerHTML = `<div style="grid-column:1/-1;text-align:center;padding:40px;color:var(--danger)">${esc(err.message)}</div>`;
  }
}
function renderProductCard(p) {
  const inCompare = state.compare.includes(p.id);
  return `<div class="product-card" style="position:relative" data-id="${p.id}">
    <label class="compare-check filter-checkbox"><input type="checkbox" class="compare-toggle" data-id="${p.id}" ${inCompare ? 'checked' : ''} /> Compare</label>
    <img class="product-card__img" src="${esc(p.image_path || 'https://placehold.co/400x300/141729/8891aa')}" alt="${esc(p.title)}" loading="lazy" onerror="this.src='https://placehold.co/400x300/141729/8891aa?text=No+Image'" />
    <div class="product-card__body" onclick="showQuickView(${p.id})">
      <h3 class="product-card__title">${esc(p.title)}</h3>
      <p class="product-card__desc">${esc(p.short_description || p.description)}</p>
      <div class="product-card__meta">
        <span><span class="product-card__price">$${Number(p.price).toFixed(2)}</span>${p.compare_at_price ? `<span class="product-card__compare">$${Number(p.compare_at_price).toFixed(2)}</span>` : ''}</span>
        <span class="product-card__badge">${esc(p.category)}</span>
      </div>
      <div style="font-size:.72rem;color:var(--text-secondary);margin-top:6px">★ ${p.rating||'0.0'} · ${p.sales_count||0} sold · <span class="${p.stock_quantity > 10 ? 'stock-ok' : p.stock_quantity > 0 ? 'stock-low' : 'stock-out'}">${p.stock_quantity > 0 ? p.stock_quantity + ' in stock' : 'Out of stock'}</span></div>
      <div class="product-card__actions">
        <button class="btn btn--sm btn--primary add-to-cart" data-id="${p.id}">Add to Cart</button>
        <button class="btn btn--sm add-to-wishlist" data-id="${p.id}">♡</button>
      </div>
    </div>
  </div>`;
}
function esc(t) { const d = document.createElement('div'); d.textContent = t; return d.innerHTML; }

// Feature 44: Quick View Modal
async function showQuickView(id) {
  try { const p = await api(`/products/${id}`); renderQuickView(p); } catch (err) { toast(err.message, 'error'); }
}
function renderQuickView(p) {
  const el = $('#quickViewContent');
  el.innerHTML = `<div class="product-detail">
    <div><img class="product-detail__img" src="${esc(p.image_path)}" alt="${esc(p.title)}" />
      <div class="product-detail__gallery">${(p.gallery||[]).map((u,i) => `<img src="${esc(u)}" class="${i===0?'active':''}" onclick="this.parentElement.querySelectorAll('img').forEach(x=>x.classList.remove('active'));this.classList.add('active');this.parentElement.previousElementSibling.src=this.src" />`).join('')}</div>
    </div>
    <div class="product-detail__info">
      <h2>${esc(p.title)}</h2>
      <div class="product-detail__price">$${Number(p.price).toFixed(2)} ${p.compare_at_price ? `<span style="font-size:.9rem;color:var(--text-secondary);text-decoration:line-through">$${Number(p.compare_at_price).toFixed(2)}</span>` : ''}</div>
      <div style="margin-bottom:10px;font-size:.85rem">★ ${p.rating||'0.0'} · ${p.review_count||0} reviews · ${p.sales_count||0} sold</div>
      <p class="product-detail__desc">${esc(p.description)}</p>
      <div style="margin-bottom:12px;font-size:.82rem"><strong>Stock:</strong> <span class="${p.stock_quantity > 10 ? 'stock-ok' : p.stock_quantity > 0 ? 'stock-low' : 'stock-out'}">${p.stock_quantity > 0 ? p.stock_quantity + ' available' : 'Out of stock'}</span></div>
      <div class="form-actions">
        <button class="btn btn--primary add-to-cart" data-id="${p.id}">Add to Cart</button>
        <button class="btn add-to-wishlist" data-id="${p.id}">♡ Wishlist</button>
        <button class="btn btn--sm close-modal">Close</button>
      </div>
      <h4 style="margin:16px 0 8px">Reviews</h4>
      ${(p.reviews||[]).map(r => `<div class="review-card"><div class="review-card__user">${esc(r.username)} <span class="stars">${'★'.repeat(r.rating)+'☆'.repeat(5-r.rating)}</span></div><div class="review-card__comment">${esc(r.comment)}</div></div>`).join('') || '<p style="color:var(--text-secondary);font-size:.85rem">No reviews yet.</p>'}
    </div>
  </div>`;
  $('#quickViewModal').style.display = '';
  el.querySelector('.close-modal')?.addEventListener('click', () => { $('#quickViewModal').style.display = 'none'; });
}

// Feature 45: Comparison
function toggleCompare(pid) {
  const idx = state.compare.indexOf(pid);
  if (idx > -1) state.compare.splice(idx, 1);
  else if (state.compare.length < 4) state.compare.push(pid);
  else return toast('Max 4 products to compare', 'warning');
  localStorage.setItem('nexus_compare', JSON.stringify(state.compare));
  renderCompare();
}
async function renderCompare() {
  const grid = $('#compareGrid');
  if (!state.compare.length) { grid.innerHTML = '<p style="color:var(--text-secondary)">Add products to compare from the catalog.</p>'; return; }
  try {
    const prods = await Promise.all(state.compare.map(id => api(`/products/${id}`)));
    grid.innerHTML = `<div class="compare-card"><strong>Price</strong></div>` + prods.map(p => `<div class="compare-card"><img src="${esc(p.image_path)}" /><strong>${esc(p.title)}</strong><div>$${p.price.toFixed(2)}</div><div>★ ${p.rating||'0'}</div><div>${p.stock_quantity > 0 ? '✓ In Stock' : '✕ Out'}</div><div>${esc(p.category)}</div><button class="btn btn--sm btn--danger" onclick="removeCompare(${p.id})">Remove</button></div>`).join('');
  } catch {}
}
function removeCompare(id) { state.compare = state.compare.filter(x => x !== id); localStorage.setItem('nexus_compare', JSON.stringify(state.compare)); renderCompare(); }

// ─── Cart ───────────────────────────────────────────────────
async function loadCart() {
  if (!state.token) { $('#cartContent').innerHTML = '<p style="text-align:center;padding:40px;color:var(--text-secondary)">Sign in to view cart.</p>'; return; }
  try { state.cart = await api('/cart'); renderCart(); } catch (err) { $('#cartContent').innerHTML = `<p style="color:var(--danger)">${esc(err.message)}</p>`; }
}
async function loadCartCount() {
  if (!state.token) { $('#cartBadge').textContent = '0'; return; }
  try { const c = await api('/cart'); const n = c.items.reduce((s,i) => s + i.quantity, 0); $('#cartBadge').textContent = n; } catch { $('#cartBadge').textContent = '0'; }
}
async function addToCart(pid, qty = 1) {
  if (!state.token) { toast('Sign in first', 'warning'); return; }
  try { state.cart = await api('/cart', { method: 'POST', body: { product_id: pid, quantity: qty } }); toast('Added to cart!', 'success'); loadCartCount(); } catch (err) { toast(err.message, 'error'); }
}
async function updateCartQty(iid, qty) {
  try { state.cart = await api(`/cart/${iid}`, { method: 'PUT', body: { quantity: qty } }); renderCart(); loadCartCount(); } catch (err) { toast(err.message, 'error'); }
}
async function removeCart(iid) { try { state.cart = await api(`/cart/${iid}`, { method: 'DELETE' }); toast('Removed', 'info'); renderCart(); loadCartCount(); } catch (err) { toast(err.message, 'error'); } }
async function saveForLater(iid) { try { state.cart = await api(`/cart/save-for-later/${iid}`, { method: 'POST' }); renderCart(); } catch (err) { toast(err.message, 'error'); } }
function renderCart() {
  const { items, saved, subtotal } = state.cart;
  const el = $('#cartContent');
  if (!items.length && !saved.length) { el.innerHTML = '<p style="text-align:center;padding:40px;color:var(--text-secondary)">Cart is empty.</p>'; $('#checkoutSection').style.display = 'none'; return; }
  const ship = subtotal >= 50 ? 0 : 5.99;
  const tax = subtotal * 0.08;
  const disc = state.couponDiscount;
  const total = Math.max(0, subtotal + tax + ship - disc);
  el.innerHTML = `
    <div class="cart-items">${items.map(i => `
      <div class="cart-item">
        <img class="cart-item__img" src="${esc(i.image_path||'')}" />
        <div class="cart-item__info"><div class="cart-item__title">${esc(i.title)}</div><div class="cart-item__price">$${(i.price).toFixed(2)}</div></div>
        <div class="cart-qty"><button class="btn btn--sm" onclick="updateCartQty(${i.id},${Math.max(1,i.quantity-1)})">−</button>
          <input type="text" value="${i.quantity}" readonly />
          <button class="btn btn--sm" onclick="updateCartQty(${i.id},${i.quantity+1})">+</button></div>
        <div style="font-weight:600">$${(i.price*i.quantity).toFixed(2)}</div>
        <div style="display:flex;gap:4px"><button class="btn btn--sm" onclick="saveForLater(${i.id})">Save</button><button class="btn btn--sm btn--danger" onclick="removeCart(${i.id})">✕</button></div>
      </div>
    `).join('')}</div>
    ${saved.length ? `<h4 style="margin:16px 0 8px;font-size:.9rem;color:var(--text-secondary)">Saved for Later</h4><div class="cart-items">${saved.map(i => `
      <div class="cart-item" style="opacity:.6">
        <img class="cart-item__img" src="${esc(i.image_path||'')}" />
        <div class="cart-item__info"><div class="cart-item__title">${esc(i.title)}</div><div class="cart-item__price">$${(i.price).toFixed(2)}</div></div>
        <button class="btn btn--sm" onclick="saveForLater(${i.id})">Move to Cart</button>
        <button class="btn btn--sm btn--danger" onclick="removeCart(${i.id})">✕</button></div>
    `).join('')}</div>` : ''}
    <div class="cart-summary">
      <div class="cart-summary__row"><span>Subtotal</span><span>$${subtotal.toFixed(2)}</span></div>
      <div class="cart-summary__row"><span>Tax (8%)</span><span>$${tax.toFixed(2)}</span></div>
      <div class="cart-summary__row"><span>Shipping</span><span>${ship === 0 ? 'FREE' : '$'+ship.toFixed(2)}</span></div>
      ${state.couponCode ? `<div class="cart-summary__row" style="color:var(--accent)"><span>Coupon: ${state.couponCode}</span><span>-$${disc.toFixed(2)}</span></div>` : ''}
      <div class="cart-summary__row cart-summary__total"><span>Total</span><span>$${total.toFixed(2)}</span></div>
    </div>
    <button class="btn btn--primary btn--lg" id="proceedCheckout" style="margin-top:14px">Proceed to Checkout</button>`;
  $('#checkoutSection').style.display = 'none';
}
async function applyCoupon() {
  const code = $('#coCoupon').value.trim().toUpperCase();
  if (!code) return;
  try {
    const d = await api(`/coupons/validate/${code}`);
    if (d.valid) {
      state.couponCode = d.code; state.couponData = d;
      state.couponDiscount = state.cart.subtotal * d.discount_percent / 100;
      $('#couponMsg').textContent = `${d.discount_percent}% applied!`; $('#couponMsg').style.color = 'var(--accent)';
      renderCart();
    } else { $('#couponMsg').textContent = 'Invalid coupon'; $('#couponMsg').style.color = 'var(--danger)'; }
  } catch (err) { $('#couponMsg').textContent = err.message; $('#couponMsg').style.color = 'var(--danger)'; }
}

// ─── Checkout ───────────────────────────────────────────────
async function handleCheckout(e) {
  e.preventDefault();
  const btn = $('#placeOrderBtn'); btn.disabled = true; btn.textContent = 'Processing...';
  try {
    const body = {
      shipping_name: $('#coName').value.trim(), shipping_email: $('#coEmail').value.trim(),
      shipping_address: $('#coAddress').value.trim(), shipping_city: $('#coCity').value.trim(),
      shipping_state: $('#coState').value.trim(), shipping_zip: $('#coZip').value.trim(),
      shipping_country: $('#coCountry').value.trim(), shipping_phone: $('#coPhone').value.trim(),
      card_name: $('#coCardName').value.trim(), card_number: $('#coCardNumber').value.replace(/\s/g,''),
      card_expiry: $('#coCardExpiry').value.trim(), card_cvv: $('#coCardCvv').value.trim(),
      payment_method: $('#coPayment').value, currency: $('#coCurrency').value,
      loyalty_points: parseInt($('#coLoyalty').value) || 0,
    };
    if (state.couponCode) body.coupon_code = state.couponCode;
    const order = await api('/orders', { method: 'POST', body });
    state.couponCode = null; state.couponDiscount = 0;
    $('#checkoutMsg').innerHTML = `<div style="text-align:center;padding:20px"><h3 style="color:var(--accent)">Order Placed! 🎉</h3><p>Order #${order.id} — Total $${order.total.toFixed(2)}</p>
      <div class="form-actions" style="justify-content:center"><button class="btn btn--primary" onclick="showInvoice(${order.id})">View Invoice</button>
      <button class="btn" onclick="navigate('dashboard')">Dashboard</button></div></div>`;
    $('#checkoutForm').reset(); loadCartCount(); toast('Order placed!', 'success');
  } catch (err) { $('#checkoutMsg').innerHTML = `<p style="color:var(--danger)">${esc(err.message)}</p>`; }
  finally { btn.disabled = false; btn.textContent = 'Place Order'; }
}

// ─── Invoice ────────────────────────────────────────────────
async function showInvoice(oid) {
  try {
    const d = await api(`/orders/${oid}/invoice`);
    const o = d.order, items = d.items;
    const modal = document.createElement('div');
    modal.className = 'modal-overlay';
    modal.innerHTML = `<div class="modal"><button class="modal-close" onclick="this.closest('.modal-overlay').remove()">✕</button>
      <h2>Invoice #${o.id}</h2>
      <p style="font-size:.82rem;color:var(--text-secondary)">${new Date(o.created_at).toLocaleDateString('en-US',{year:'numeric',month:'long',day:'numeric'})}</p>
      <p style="margin:10px 0"><strong>${esc(o.shipping_name)}</strong><br />${esc(o.shipping_address)}, ${esc(o.shipping_city)} ${o.shipping_state||''} ${o.shipping_zip}</p>
      <table class="invoice-table"><thead><tr><th>Item</th><th>Qty</th><th>Price</th><th>Total</th></tr></thead>
      <tbody>${items.map(i => `<tr><td>${esc(i.title)}</td><td>${i.quantity}</td><td>$${i.unit_price.toFixed(2)}</td><td>$${(i.quantity*i.unit_price).toFixed(2)}</td></tr>`).join('')}</tbody></table>
      <div style="border-top:2px solid var(--border);padding-top:10px;margin-top:10px">
        <div style="display:flex;justify-content:space-between"><span>Subtotal</span><span>$${o.subtotal.toFixed(2)}</span></div>
        <div style="display:flex;justify-content:space-between"><span>Tax</span><span>$${o.tax.toFixed(2)}</span></div>
        <div style="display:flex;justify-content:space-between"><span>Shipping</span><span>${o.shipping > 0 ? '$'+o.shipping.toFixed(2) : 'FREE'}</span></div>
        ${o.discount_amount > 0 ? `<div style="display:flex;justify-content:space-between;color:var(--accent)"><span>Discount</span><span>-$${o.discount_amount.toFixed(2)}</span></div>` : ''}
        <div style="display:flex;justify-content:space-between;font-size:1.2rem;font-weight:700;margin-top:6px"><span>Total</span><span>$${o.total.toFixed(2)}</span></div>
      </div>
      <div class="form-actions" style="justify-content:center;margin-top:14px">
        <button class="btn btn--primary" onclick="window.print()">Print</button>
        <a class="btn" href="${API}/orders/${oid}/invoice/pdf?token=${state.token}" target="_blank">Download PDF</a>
      </div></div>`;
    document.body.appendChild(modal);
    modal.onclick = (e) => { if (e.target === modal) modal.remove(); };
  } catch (err) { toast(err.message, 'error'); }
}

// ─── Wishlist ───────────────────────────────────────────────
async function addToWishlist(pid) {
  if (!state.token) { toast('Sign in first', 'warning'); return; }
  try { await api('/wishlist', { method: 'POST', body: { product_id: pid } }); toast('Added to wishlist!', 'success'); } catch (err) { toast(err.message, 'info'); }
}
async function removeFromWishlist(pid) { try { await api(`/wishlist/${pid}`, { method: 'DELETE' }); toast('Removed', 'info'); loadWishlistPage(); } catch (err) { toast(err.message, 'error'); } }
async function loadWishlistPage() {
  if (!state.token) { $('#wishlistGrid').innerHTML = '<p style="color:var(--text-secondary)">Sign in to use wishlist.</p>'; return; }
  try {
    const items = await api('/wishlist');
    if (!items.length) { $('#wishlistGrid').innerHTML = '<p style="color:var(--text-secondary)">Wishlist is empty.</p>'; return; }
    $('#wishlistGrid').innerHTML = items.map(p => `
      <div class="product-card"><div class="product-card__body"><h3 class="product-card__title">${esc(p.title)}</h3>
        <div class="product-card__price">$${p.price.toFixed(2)}</div>
        <div class="product-card__actions"><button class="btn btn--sm btn--primary" onclick="addToCart(${p.product_id})">Add to Cart</button>
        <button class="btn btn--sm btn--danger" onclick="removeFromWishlist(${p.product_id})">Remove</button></div></div></div>
    `).join('');
  } catch (err) { $('#wishlistGrid').innerHTML = `<p style="color:var(--danger)">${esc(err.message)}</p>`; }
}

// ─── Dashboard ──────────────────────────────────────────────
async function loadDashboard() {
  if (!state.user) return;
  loadOrders(); loadReturns(); loadRewards(); loadAffiliate(); loadAlerts(); loadProfile(); loadSessions();
}
async function loadOrders() {
  try {
    const orders = await api('/orders');
    $('#dashOrders').innerHTML = orders.length ? orders.map(o => `
      <div class="cart-item" style="cursor:pointer" onclick="showInvoice(${o.id})">
        <div class="cart-item__info"><div class="cart-item__title">Order #${o.id}</div><span style="font-size:.78rem;color:var(--text-secondary)">${new Date(o.created_at).toLocaleDateString()} · ${o.items?.length || 0} items</span></div>
        <span style="font-weight:600">$${o.total.toFixed(2)}</span>
        <span style="font-size:.78rem;color:${o.status === 'delivered' ? 'var(--accent)' : o.status === 'cancelled' ? 'var(--danger)' : 'var(--warning)'}">${o.status}</span>
        ${o.tracking_number ? `<span style="font-size:.72rem;color:var(--text-secondary)">📦 ${esc(o.tracking_number)}</span>` : ''}
      </div>
    `).join('') : '<p style="color:var(--text-secondary);padding:20px">No orders yet.</p>';
  } catch (err) { $('#dashOrders').innerHTML = `<p style="color:var(--danger)">${esc(err.message)}</p>`; }
}
async function loadReturns() {
  try {
    const rets = await api('/returns');
    $('#dashReturns').innerHTML = rets.length ? rets.map(r => `
      <div class="cart-item"><div class="cart-item__info"><div class="cart-item__title">Return #${r.id} — Order #${r.order_id}</div>
        <span style="font-size:.8rem">${esc(r.reason)}</span></div><span style="color:${r.status === 'approved' ? 'var(--accent)' : r.status === 'rejected' ? 'var(--danger)' : 'var(--warning)'}">${r.status}</span></div>
    `).join('') : '<p style="color:var(--text-secondary)">No returns.</p>';
  } catch {}
}
async function loadRewards() {
  try {
    const d = await api('/loyalty');
    $('#dashRewards').innerHTML = `<div class="analytics-grid"><div class="analytics-card"><span class="analytics-card__num">${d.points}</span><span class="analytics-card__label">Points Balance</span></div></div>
      <h4 style="margin:16px 0 8px">History</h4>
      ${(d.history||[]).map(h => `<div style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border);font-size:.85rem"><span>${esc(h.reason)}</span><span style="color:${h.points > 0 ? 'var(--accent)' : 'var(--danger)'}">${h.points > 0 ? '+' : ''}${h.points}</span><span style="color:var(--text-secondary);font-size:.78rem">${new Date(h.created_at).toLocaleDateString()}</span></div>`).join('') || '<p style="color:var(--text-secondary)">No transactions yet.</p>'}`;
  } catch {}
}
async function loadAffiliate() {
  try {
    const d = await api('/affiliate/stats');
    $('#dashAffiliate').innerHTML = `<div class="analytics-grid">
      <div class="analytics-card"><span class="analytics-card__num">${esc(d.code)}</span><span class="analytics-card__label">Your Code</span></div>
      <div class="analytics-card"><span class="analytics-card__num">$${(d.earnings||0).toFixed(2)}</span><span class="analytics-card__label">Earnings</span></div>
      <div class="analytics-card"><span class="analytics-card__num">${d.clicks||0}</span><span class="analytics-card__label">Clicks</span></div>
      <div class="analytics-card"><span class="analytics-card__num">${d.conversions||0}</span><span class="analytics-card__label">Conversions</span></div>
    </div><p style="margin-top:12px;font-size:.85rem;color:var(--text-secondary)">Share your referral code: <strong>${esc(d.code)}</strong></p>`;
  } catch {}
}
async function loadAlerts() {
  try {
    const alerts = await api('/price-alerts');
    $('#dashAlerts').innerHTML = alerts.length ? alerts.map(a => `
      <div style="display:flex;justify-content:space-between;padding:10px;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-sm);margin-bottom:6px">
        <span>${esc(a.title)} — target $${a.target_price.toFixed(2)} (current $${a.price.toFixed(2)})</span>
        <button class="btn btn--sm btn--danger" onclick="deletePriceAlert(${a.id})">Remove</button>
      </div>
    `).join('') : '<p style="color:var(--text-secondary)">No price alerts set.</p>';
  } catch {}
}
function deletePriceAlert(id) { api(`/price-alerts/${id}`,{method:'DELETE'}).then(()=>{toast('Removed','info');loadAlerts();}).catch(err=>toast(err.message,'error')); }
function loadProfile() {
  if (!state.user) return;
  $('#profUsername').value = state.user.username || '';
  $('#profEmail').value = state.user.email || '';
  $('#profAvatar').value = state.user.avatar_url || '';
  $('#profCurrency').value = state.user.currency || 'USD';
  $('#profLocale').value = state.user.locale || 'en';
}
async function handleProfileUpdate(e) {
  e.preventDefault();
  try {
    const body = { username: $('#profUsername').value.trim(), email: $('#profEmail').value.trim(), avatar_url: $('#profAvatar').value.trim(), currency: $('#profCurrency').value, locale: $('#profLocale').value };
    const cpw = $('#profCurPw').value, npw = $('#profNewPw').value;
    if (cpw && npw) { body.current_password = cpw; body.new_password = npw; }
    const d = await api('/auth/profile', { method: 'PUT', body });
    state.user = d; $('#profileMsg').textContent = 'Profile updated!'; $('#profileMsg').style.color = 'var(--accent)';
    $('#profCurPw').value = ''; $('#profNewPw').value = '';
    if (body.locale) setLocale(body.locale);
  } catch (err) { $('#profileMsg').textContent = err.message; $('#profileMsg').style.color = 'var(--danger)'; }
}

// ─── 2FA (Feature 31) ──────────────────────────────────────
async function setup2FA() {
  try {
    const res = await fetch(`${API}/auth/2fa/setup`, { headers: { 'Authorization': `Bearer ${state.token}` } });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    $('#qrcodeImg').src = url;
    $('#qrcodeContainer').style.display = '';
    $('#verify2faInput').style.display = '';
  } catch (err) { toast(err.message, 'error'); }
}
async function verify2FA() {
  try {
    await api('/auth/2fa/verify', { method: 'POST', body: { code: $('#verify2faCode').value.trim() } });
    toast('2FA enabled!', 'success'); $('#2faMsg').textContent = 'Two-factor authentication is now active.';
  } catch (err) { $('#2faMsg').textContent = err.message; }
}
async function loadSessions() {
  try {
    const sessions = await api('/auth/sessions');
    $('#sessionsList').innerHTML = sessions.map(s => `
      <div style="display:flex;justify-content:space-between;padding:8px;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-sm);margin-bottom:4px;font-size:.82rem">
        <span>${esc(s.ip_address||'Unknown')} · ${esc(s.user_agent||'').slice(0,40)} ${!s.is_active ? '(inactive)' : ''}</span>
        <span style="color:var(--text-secondary)">${new Date(s.last_activity).toLocaleString()}</span>
        ${s.is_active ? `<button class="btn btn--sm btn--danger" onclick="revokeSession(${s.id})">Revoke</button>` : ''}
      </div>
    `).join('');
  } catch {}
}
function revokeSession(sid) { api(`/auth/sessions/${sid}`,{method:'DELETE'}).then(()=>{toast('Revoked','info');loadSessions();}).catch(err=>toast(err.message,'error')); }

// ─── Notifications ─────────────────────────────────────────
async function loadNotifications() {
  try {
    const notifs = await api('/notifications');
    if (!notifs.length) { $('#notificationsList').innerHTML = '<p style="color:var(--text-secondary);padding:20px">No notifications.</p>'; return; }
    $('#notificationsList').innerHTML = notifs.map(n => `
      <div class="notification-card ${n.is_read ? '' : 'unread'}" onclick="markNotifRead(${n.id})">
        <div style="flex:1"><div class="notification-card__title">${esc(n.title)}</div>
          ${n.body ? `<div class="notification-card__body">${esc(n.body)}</div>` : ''}</div>
        <div class="notification-card__time">${timeAgo(n.created_at)}</div>
      </div>
    `).join('');
  } catch {}
}
async function loadNotifCount() {
  if (!state.token) return;
  try { const d = await api('/notifications/unread-count'); state.notifCount = d.count; $('#notifBadge').textContent = d.count || '0'; $('#notifBadge').style.display = d.count ? '' : 'none'; } catch {}
}
async function markNotifRead(id) { try { await api(`/notifications/${id}/read`,{method:'PUT'}); loadNotifications(); loadNotifCount(); } catch {} }
async function readAllNotifs() { try { await api('/notifications/read-all',{method:'POST'}); loadNotifications(); loadNotifCount(); } catch {} }
function timeAgo(d) { const s = Math.floor((Date.now()-new Date(d).getTime())/1000); if (s<60)return 'just now'; if (s<3600)return Math.floor(s/60)+'m ago'; if (s<86400)return Math.floor(s/3600)+'h ago'; return Math.floor(s/86400)+'d ago'; }

// ─── WebSocket Chat (Feature 50) ────────────────────────────
function connectWebSocket() {
  if (!state.token || chatSocket) return;
  chatSocket = new WebSocket(`ws://localhost:5000/chat?token=${state.token}`);
  chatSocket.onmessage = (e) => {
    try { const d = JSON.parse(e.data); if (d.type === 'chat_message') appendChatMsg(d); } catch {}
  };
}
function appendChatMsg(d) {
  const el = $('#chatMessages');
  el.innerHTML += `<div class="chat-msg chat-msg--${d.from === 'admin' ? 'admin' : 'user'}"><strong>${d.from}:</strong> ${esc(d.message)}</div>`;
  el.scrollTop = el.scrollHeight;
}
function sendChat() {
  const inp = $('#chatInput');
  const msg = inp.value.trim();
  if (!msg || !chatSocket) return;
  chatSocket.send(JSON.stringify({ type: 'chat_message', message: msg, name: state.user?.username || 'User', email: state.user?.email || '' }));
  appendChatMsg({ from: 'You', message: msg });
  inp.value = '';
}

// ─── Admin: Analytics ──────────────────────────────────────
async function loadAdminAnalytics() {
  try {
    const d = await api('/admin/analytics');
    $('#analyticsGrid').innerHTML = `
      <div class="analytics-card"><span class="analytics-card__num">$${(d.total_revenue||0).toLocaleString()}</span><span class="analytics-card__label">Revenue</span></div>
      <div class="analytics-card"><span class="analytics-card__num">${d.total_orders}</span><span class="analytics-card__label">Orders</span></div>
      <div class="analytics-card"><span class="analytics-card__num">${d.total_products}</span><span class="analytics-card__label">Products</span></div>
      <div class="analytics-card"><span class="analytics-card__num">${d.total_users}</span><span class="analytics-card__label">Users</span></div>
      <div class="analytics-card"><span class="analytics-card__num">${d.total_units_sold}</span><span class="analytics-card__label">Units Sold</span></div>
      <div class="analytics-card"><span class="analytics-card__num">$${(d.average_order_value||0).toFixed(2)}</span><span class="analytics-card__label">Avg Order</span></div>
      <div class="analytics-card"><span class="analytics-card__num">${d.pending_orders}</span><span class="analytics-card__label">Pending</span></div>
      <div class="analytics-card"><span class="analytics-card__num">${d.low_stock_products}</span><span class="analytics-card__label">Low Stock</span></div>
      <div class="analytics-card"><span class="analytics-card__num">${d.out_of_stock_products}</span><span class="analytics-card__label">Out of Stock</span></div>
      <div class="analytics-card"><span class="analytics-card__num">${d.unread_messages}</span><span class="analytics-card__label">Unread Msgs</span></div>
      <div class="analytics-card"><span class="analytics-card__num">${d.pending_reviews}</span><span class="analytics-card__label">Pending Rev</span></div>
      <div class="analytics-card"><span class="analytics-card__num">${d.pending_returns}</span><span class="analytics-card__label">Returns</span></div>
    `;
    // Feature 64: Chart.js
    if (d.revenue_by_month?.length && typeof Chart !== 'undefined') {
      const ctx = document.getElementById('revenueChart')?.getContext('2d');
      if (ctx) {
        if (revenueChart) revenueChart.destroy();
        revenueChart = new Chart(ctx, {
          type: 'bar',
          data: { labels: d.revenue_by_month.map(r => r.month).reverse(), datasets: [{ label: 'Revenue', data: d.revenue_by_month.map(r => r.revenue).reverse(), backgroundColor: 'rgba(124,130,248,.6)', borderColor: '#7c82f8', borderWidth: 1 }] },
          options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,.05)' } }, x: { grid: { display: false } } } }
        });
      }
    }
    checkLowStock();
  } catch (err) { $('#analyticsGrid').innerHTML = `<p style="color:var(--danger)">${esc(err.message)}</p>`; }
}
async function checkLowStock() {
  try {
    const d = await api('/admin/analytics');
    const banner = $('#lowStockAdminBanner');
    if (d.low_stock_products > 0 || d.out_of_stock_products > 0) {
      banner.innerHTML = `⚠️ ${d.low_stock_products} low stock, ${d.out_of_stock_products} out of stock.`;
      banner.style.display = '';
      $('#lowStockBanner').style.display = d.low_stock_products > 0 ? '' : 'none';
    } else { banner.style.display = 'none'; $('#lowStockBanner').style.display = 'none'; }
  } catch {}
}

// ─── Admin: Products CRUD ──────────────────────────────────
async function loadAdminProducts() {
  try {
    const prods = await api('/products?sort=created_at&order=DESC');
    $('#adminProductsBody').innerHTML = prods.length ? prods.map(p => `<tr><td>${p.id}</td><td><strong>${esc(p.title)}</strong></td><td>$${p.price.toFixed(2)} ${p.compare_at_price ? `<span style="text-decoration:line-through;color:var(--text-secondary)">$${p.compare_at_price.toFixed(2)}</span>` : ''}</td><td style="color:${p.stock_quantity < 5 ? 'var(--danger)' : ''}">${p.stock_quantity}</td><td>${esc(p.category)}</td><td>${p.sales_count}</td><td>${p.is_bundle ? '✓' : ''}</td><td><div class="form-actions"><button class="btn btn--sm admin-edit" data-id="${p.id}">Edit</button><button class="btn btn--sm btn--danger admin-del" data-id="${p.id}">Del</button><button class="btn btn--sm" onclick="if(prompt('Factor (0.5-2):'))fetch('${API}/products/${p.id}/dynamic-price',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer ${state.token}'},body:JSON.stringify({factor:parseFloat(prompt('Factor:'))})}).then(r=>r.json()).then(d=>{toast('Price updated','success');loadAdminProducts()}).catch(e=>toast(e.message,'error'))">💰</button></div></td></tr>`).join('') : '<tr><td colspan="8" style="text-align:center;padding:20px;color:var(--text-secondary)">No products.</td></tr>';
  } catch (err) { toast(err.message, 'error'); }
}
function showAdminProductForm(p = null) {
  const panel = $('#adminProductForm'); panel.style.display = 'block';
  $('#apFormTitle').textContent = p ? 'Edit Product' : 'Add Product';
  $('#apId').value = p ? p.id : '';
  $('#apTitle').value = p ? p.title : ''; $('#apPrice').value = p ? p.price : '';
  $('#apCompare').value = p ? (p.compare_at_price||'') : ''; $('#apStock').value = p ? p.stock_quantity : '';
  $('#apCategory').value = p ? p.category : 'general'; $('#apTags').value = p ? (p.tags||'') : '';
  $('#apImage').value = p ? p.image_path : ''; $('#apDesc').value = p ? p.description : '';
  $('#apShortDesc').value = p ? (p.short_description||'') : '';
  $('#apFeatured').checked = p ? !!p.is_featured : false;
  $('#apIsBundle').checked = p ? !!p.is_bundle : false;
  $('#apBundleDisc').value = p ? (p.bundle_discount||0) : '';
  $('#apSeoTitle').value = p ? (p.seo_title||'') : '';
  $('#apTitle').focus();
}
function hideAdminProductForm() { $('#adminProductForm').style.display = 'none'; $('#apForm').reset(); }
async function handleAdminProductSave(e) {
  e.preventDefault();
  const id = $('#apId').value;
  const body = { title: $('#apTitle').value.trim(), price: parseFloat($('#apPrice').value)||0, compare_at_price: parseFloat($('#apCompare').value)||null, stock_quantity: parseInt($('#apStock').value)||0, category: $('#apCategory').value, tags: $('#apTags').value.trim(), image_path: $('#apImage').value.trim(), description: $('#apDesc').value.trim(), short_description: $('#apShortDesc').value.trim(), is_featured: $('#apFeatured').checked ? 1 : 0, is_bundle: $('#apIsBundle').checked ? 1 : 0, bundle_discount: parseFloat($('#apBundleDisc').value)||0, seo_title: $('#apSeoTitle').value.trim() };
  if (!body.title) return toast('Title required', 'error');
  try {
    if (id) await api(`/products/${id}`, { method: 'PUT', body });
    else await api('/products', { method: 'POST', body });
    hideAdminProductForm(); loadAdminProducts(); toast(id ? 'Updated' : 'Created', 'success');
  } catch (err) { toast(err.message, 'error'); }
}
async function adminDeleteProduct(id) { if (!confirm('Delete?')) return; try { await api(`/products/${id}`,{method:'DELETE'}); loadAdminProducts(); toast('Deleted','info'); } catch(err) { toast(err.message,'error'); } }
function loadProductForEdit(id) { api(`/products/${id}`).then(p => showAdminProductForm(p)).catch(err => toast(err.message,'error')); }

// ─── Admin: Users ──────────────────────────────────────────
async function loadAdminUsers() {
  try {
    const users = await api('/admin/users');
    $('#adminUsersBody').innerHTML = users.map(u => `<tr><td>${u.id}</td><td>${esc(u.username)}</td><td>${esc(u.email)}</td><td style="color:${u.role === 'admin' ? 'var(--primary)' : u.role === 'banned' ? 'var(--danger)' : 'var(--text)'}">${u.role}</td><td>${u.totp_enabled ? '✓' : ''}</td><td>${u.loyalty_points||0}</td><td style="font-size:.78rem">${new Date(u.created_at).toLocaleDateString()}</td><td><div class="form-actions">${u.role !== 'admin' ? `<button class="btn btn--sm admin-promote" data-id="${u.id}" data-role="admin">Admin</button><button class="btn btn--sm btn--danger admin-ban" data-id="${u.id}" data-role="banned">Ban</button>` : ''}<button class="btn btn--sm admin-unban" data-id="${u.id}" data-role="client" style="${u.role !== 'banned' ? 'display:none' : ''}">Unban</button></div></td></tr>`).join('');
  } catch (err) { toast(err.message, 'error'); }
}
async function adminUpdateRole(uid, role) { try { await api(`/admin/users/${uid}/role`,{method:'PUT',body:{role}}); loadAdminUsers(); toast('Role updated','success'); } catch(err) { toast(err.message,'error'); } }

// ─── Admin: Messages ───────────────────────────────────────
async function loadAdminMessages() {
  try {
    const msgs = await api('/messages');
    $('#adminMessagesBody').innerHTML = msgs.map(m => `<tr style="${m.is_read ? '' : 'font-weight:600'}"><td>${m.id}</td><td>${esc(m.client_name)}</td><td>${esc(m.email)}</td><td>${esc(m.subject)}</td><td style="max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(m.message)}</td><td>${m.admin_reply ? esc(m.admin_reply).slice(0,30) : '—'}</td><td style="font-size:.78rem">${new Date(m.created_at).toLocaleDateString()}</td><td><div class="form-actions">${m.is_read ? '' : `<button class="btn btn--sm admin-mark-read" data-id="${m.id}">Read</button>`}<button class="btn btn--sm admin-reply" data-id="${m.id}">Reply</button><button class="btn btn--sm btn--danger admin-del-msg" data-id="${m.id}">Del</button></div></td></tr>`).join('');
  } catch (err) { toast(err.message, 'error'); }
}
function adminMarkRead(id) { api(`/messages/${id}/read`,{method:'PUT'}).then(()=>loadAdminMessages()).catch(err=>toast(err.message,'error')); }
function adminReply(id) { const r = prompt('Reply:'); if (r) api(`/messages/${id}/reply`,{method:'POST',body:{reply:r}}).then(()=>{toast('Replied','success');loadAdminMessages();}).catch(err=>toast(err.message,'error')); }
function adminDeleteMsg(id) { if (confirm('Delete?')) api(`/messages/${id}`,{method:'DELETE'}).then(()=>{toast('Deleted','info');loadAdminMessages();}).catch(err=>toast(err.message,'error')); }

// ─── Admin: Coupons ────────────────────────────────────────
async function loadAdminCoupons() {
  try {
    const cs = await api('/coupons');
    $('#adminCouponsBody').innerHTML = cs.map(c => `<tr><td><strong>${esc(c.code)}</strong></td><td>${c.discount_percent}%</td><td>$${(c.min_order_amount||0).toFixed(2)}</td><td>${c.category_restrict||'—'}</td><td>${c.used_count}</td><td>${c.usage_limit||'∞'}</td><td>${c.expires_at ? new Date(c.expires_at).toLocaleDateString() : '—'}</td><td>${c.is_active ? '✓' : '✕'}</td><td><button class="btn btn--sm btn--danger" onclick="adminDeleteCoupon(${c.id})">Del</button></td></tr>`).join('');
  } catch (err) { toast(err.message,'error'); }
}
async function handleAdminCouponCreate(e) {
  e.preventDefault();
  const body = { code: $('#apCouponCode').value.trim(), discount_percent: parseInt($('#apCouponDiscount').value), min_order_amount: parseFloat($('#apCouponMin').value)||0, category_restrict: $('#apCouponCat').value || null, expires_at: $('#apCouponExpires').value||null, usage_limit: parseInt($('#apCouponLimit').value)||null, is_bundle_only: $('#apCouponBundle').checked ? 1 : 0 };
  if (!body.code || !body.discount_percent) return toast('Required fields', 'error');
  try { await api('/coupons',{method:'POST',body}); $('#apCouponForm').reset(); $('#adminCouponForm').style.display='none'; loadAdminCoupons(); toast('Created','success'); } catch(err) { toast(err.message,'error'); }
}
function adminDeleteCoupon(id) { if (confirm('Delete?')) api(`/coupons/${id}`,{method:'DELETE'}).then(()=>{loadAdminCoupons();toast('Deleted','info');}).catch(err=>toast(err.message,'error')); }

// ─── Admin: Reviews ────────────────────────────────────────
async function loadAdminReviews() {
  try { const rs = await api('/admin/reviews'); $('#adminReviewsBody').innerHTML = rs.map(r => `<tr><td>${r.id}</td><td>${esc(r.product_title||'')}</td><td>${esc(r.username)}</td><td>${'★'.repeat(r.rating)}</td><td style="max-width:150px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(r.comment)}</td><td style="font-size:.78rem">${new Date(r.created_at).toLocaleDateString()}</td><td>${r.is_approved ? 'Approved' : `<button class="btn btn--sm btn--success" onclick="adminApproveReview(${r.id})">Approve</button>`}</td></tr>`).join(''); } catch (err) { toast(err.message,'error'); }
}
function adminApproveReview(id) { api(`/admin/reviews/${id}/approve`,{method:'PUT'}).then(()=>{loadAdminReviews();toast('Approved','success');}).catch(err=>toast(err.message,'error')); }

// ─── Admin: Returns ────────────────────────────────────────
async function loadAdminReturns() {
  try { const rs = await api('/returns'); $('#adminReturnsBody').innerHTML = rs.map(r => `<tr><td>${r.id}</td><td>#${r.order_id}</td><td>${esc(r.shipping_name||'')}</td><td>${esc(r.reason)}</td><td style="color:${r.status === 'approved' ? 'var(--accent)' : r.status === 'rejected' ? 'var(--danger)' : 'var(--warning)'}">${r.status}</td><td style="font-size:.78rem">${new Date(r.created_at).toLocaleDateString()}</td><td>${r.status === 'pending' ? `<div class="form-actions"><button class="btn btn--sm btn--success" onclick="adminUpdateReturn(${r.id},'approved')">Approve</button><button class="btn btn--sm btn--danger" onclick="adminUpdateReturn(${r.id},'rejected')">Reject</button></div>` : ''}</td></tr>`).join(''); } catch (err) { toast(err.message,'error'); }
}
function adminUpdateReturn(id, status) { api(`/returns/${id}/status`,{method:'PUT',body:{status,admin_notes:prompt('Notes (optional):')||''}}).then(()=>{loadAdminReturns();toast('Updated','success');}).catch(err=>toast(err.message,'error')); }

// ─── Admin: Activity ────────────────────────────────────────
async function loadAdminActivity() {
  try {
    const logs = await api('/admin/activity-log?limit=100');
    $('#adminActivityBody').innerHTML = logs.map(l => `<tr><td>${esc(l.username||'System')}</td><td>${esc(l.action)}</td><td style="font-size:.8rem;color:var(--text-secondary)">${esc(l.details)}</td><td style="font-size:.72rem">${l.ip_address||''}</td><td style="font-size:.72rem">${new Date(l.created_at).toLocaleString()}</td></tr>`).join('');
  } catch (err) { toast(err.message,'error'); }
}

// ─── Admin: Export ─────────────────────────────────────────
async function adminExport(type) {
  try {
    const url = `${API}/admin/export/${type}`;
    const res = await fetch(url, { headers: { 'Authorization': `Bearer ${state.token}` } });
    if (!res.ok) throw new Error('Export failed');
    const blob = await res.blob();
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `nexus_${type}_${new Date().toISOString().slice(0,10)}.csv`; a.click(); URL.revokeObjectURL(a.href);
    toast('CSV downloaded', 'success');
  } catch (err) { toast(err.message, 'error'); }
}
function adminBackup() {
  fetch(`${API}/admin/backup`, { headers: { 'Authorization': `Bearer ${state.token}` } }).then(r => r.blob()).then(b => { const a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = `nexus_backup_${new Date().toISOString().slice(0,10)}.db`; a.click(); toast('Backup downloaded','success'); }).catch(e => toast(e.message,'error'));
}

// ─── Admin: Bulk Email ─────────────────────────────────────
async function handleBulkEmail(e) {
  e.preventDefault();
  try { await api('/admin/bulk-email',{method:'POST',body:{subject:$('#bulkSubject').value.trim(),body:$('#bulkBody').value.trim()}}); $('#bulkEmailMsg').textContent = 'Sent to subscribers!'; } catch(err) { $('#bulkEmailMsg').textContent = err.message; }
}

// ─── Admin Panel Switching ─────────────────────────────────
function switchAdminPanel(panel) {
  $$('.admin-panel').forEach(p => p.style.display = 'none');
  const el = $(`#apanel-${panel}`); if (el) el.style.display = '';
  $$('.admin-tab').forEach(t => t.classList.toggle('active', t.dataset.atab === panel));
  if (panel === 'products') loadAdminProducts();
  else if (panel === 'users') loadAdminUsers();
  else if (panel === 'messages') loadAdminMessages();
  else if (panel === 'coupons') loadAdminCoupons();
  else if (panel === 'reviews') loadAdminReviews();
  else if (panel === 'returns') loadAdminReturns();
  else if (panel === 'activity') loadAdminActivity();
}

// ─── Contact ────────────────────────────────────────────────
async function handleContact(e) {
  e.preventDefault();
  try { await api('/contact',{method:'POST',body:{name:$('#cName').value.trim(),email:$('#cEmail').value.trim(),subject:$('#cSubject').value.trim(),message:$('#cMessage').value.trim()}}); $('#contactForm').reset(); $('#contactFeedback').textContent = 'Message sent!'; $('#contactFeedback').style.color = 'var(--accent)'; } catch (err) { $('#contactFeedback').textContent = err.message; $('#contactFeedback').style.color = 'var(--danger)'; }
}

// ─── Event Delegation ──────────────────────────────────────
document.addEventListener('click', (e) => {
  const btn = e.target.closest('.btn');
  if (!btn) return;
  if (btn.classList.contains('add-to-cart')) { e.preventDefault(); addToCart(btn.dataset.id); return; }
  if (btn.classList.contains('add-to-wishlist')) { e.preventDefault(); addToWishlist(btn.dataset.id); return; }
  if (btn.id === 'proceedCheckout') { $('#checkoutSection').style.display = ''; $('#checkoutSection').scrollIntoView({behavior:'smooth'}); return; }
  if (btn.id === 'applyCoupon') { applyCoupon(); return; }
  if (btn.classList.contains('compare-toggle')) { e.stopPropagation(); toggleCompare(parseInt(btn.dataset.id)); return; }
  if (btn.classList.contains('export-btn')) { adminExport(btn.dataset.type); return; }
  if (btn.classList.contains('dash-tab')) {
    $$('.dash-tab').forEach(t => t.classList.remove('active')); btn.classList.add('active');
    $$('.dash-content').forEach(c => c.style.display = 'none');
    const t = $(`#dash${btn.dataset.dtab.charAt(0).toUpperCase()+btn.dataset.dtab.slice(1)}`); if (t) t.style.display = '';
    return;
  }
  if (btn.classList.contains('admin-tab')) { switchAdminPanel(btn.dataset.atab); return; }
  if (btn.id === 'adminAddProduct') { showAdminProductForm(); return; }
  if (btn.id === 'apCancel') { hideAdminProductForm(); return; }
  if (btn.classList.contains('admin-edit')) { loadProductForEdit(btn.dataset.id); return; }
  if (btn.classList.contains('admin-del')) { adminDeleteProduct(btn.dataset.id); return; }
  if (btn.classList.contains('admin-promote')||btn.classList.contains('admin-ban')||btn.classList.contains('admin-unban')) { adminUpdateRole(btn.dataset.id, btn.dataset.role); return; }
  if (btn.classList.contains('admin-mark-read')) { adminMarkRead(btn.dataset.id); return; }
  if (btn.classList.contains('admin-reply')) { adminReply(btn.dataset.id); return; }
  if (btn.classList.contains('admin-del-msg')) { adminDeleteMsg(btn.dataset.id); return; }
  if (btn.id === 'adminAddCoupon') { $('#adminCouponForm').style.display = 'block'; return; }
  if (btn.id === 'apCouponCancel') { $('#adminCouponForm').style.display = 'none'; return; }
  if (btn.id === 'adminBackupBtn') { adminBackup(); return; }
  if (btn.id === 'setup2faBtn') { setup2FA(); return; }
  if (btn.id === 'verify2faBtn') { $('#verify2faInput').style.display = ''; return; }
  if (btn.id === 'confirm2faBtn') { verify2FA(); return; }
  if (btn.id === 'readAllNotif') { readAllNotifs(); return; }
  if (btn.id === 'clearCompare') { state.compare = []; localStorage.setItem('nexus_compare','[]'); renderCompare(); return; }
  if (btn.id === 'loadMoreBtn') { loadCatalog(true); return; }
  if (btn.id === 'chatToggle') { $('#chatPanel').style.display = $('#chatPanel').style.display === 'none' ? 'flex' : 'none'; return; }
  if (btn.id === 'chatClose') { $('#chatPanel').style.display = 'none'; return; }
  if (btn.id === 'chatSend') { sendChat(); return; }
  if (btn.classList.contains('admin-tab') && btn.dataset.atab === 'email') { return; }
  if (btn.classList.contains('close-modal')) { btn.closest('.modal-overlay')?.remove(); return; }
  if (btn.id === 'adminBulkDiscount') {
    const f = prompt('Apply discount factor to all products (0.5 = 50% off, 2 = double):');
    if (f && parseFloat(f) > 0) { toast('Applying...','info'); /* simplified */ }
    return;
  }
});

// ─── Chat Enter ────────────────────────────────────────────
document.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.id === 'chatInput') { e.preventDefault(); sendChat(); } });

// ─── Modal Close on Overlay Click ──────────────────────────
document.addEventListener('click', (e) => { if (e.target.classList.contains('modal-overlay')) e.target.remove(); });

// ─── Setup Listeners ───────────────────────────────────────
function setupListeners() {
  $('#themeToggle').addEventListener('click', toggleTheme);
  $('#batterySaver').addEventListener('click', toggleBattery);
  $('#langSwitch').addEventListener('click', toggleLocale);
  document.querySelectorAll('[data-nav]').forEach(el => {
    el.addEventListener('click', (e) => { e.preventDefault(); const p = el.dataset.nav; if (p === 'logout') { handleLogout(); return; } if (p === 'auth' && state.user) { navigate('dashboard'); return; } navigate(p); $('#navLinks').classList.remove('open'); });
  });
  $('#hamburger').addEventListener('click', () => $('#navLinks').classList.toggle('open'));
  $('#loginForm').addEventListener('submit', handleLogin);
  $('#registerForm').addEventListener('submit', handleRegister);
  $('#forgotForm').addEventListener('submit', handleForgot);
  $('#resetForm').addEventListener('submit', handleReset);
  $('#goToRegister').addEventListener('click', (e) => { e.preventDefault(); showAuthForm('register'); });
  $('#goToLogin').addEventListener('click', (e) => { e.preventDefault(); showAuthForm('login'); });
  $('#goToForgot').addEventListener('click', (e) => { e.preventDefault(); showAuthForm('forgot'); });
  $('#backToLogin').addEventListener('click', (e) => { e.preventDefault(); showAuthForm('login'); });
  $('#regPassword').addEventListener('input', updatePwStrength);
  ['catalogSearch','catalogCategory','catalogSort','catalogPrice','catalogInStock','catalogFeatured'].forEach(id => {
    const el = $(`#${id}`); if (el) el.addEventListener(id === 'catalogSearch' ? 'input' : 'change', () => loadCatalog(false));
  });
  $('#contactForm').addEventListener('submit', handleContact);
  $('#profileForm').addEventListener('submit', handleProfileUpdate);
  $('#apForm').addEventListener('submit', handleAdminProductSave);
  $('#apCouponForm').addEventListener('submit', handleAdminCouponCreate);
  $('#checkoutForm').addEventListener('submit', handleCheckout);
  $('#bulkEmailForm')?.addEventListener('submit', handleBulkEmail);
  $('#footerYear').textContent = new Date().getFullYear();
  // Quick view modal close
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') { $('#quickViewModal').style.display = 'none'; document.querySelectorAll('.modal-overlay').forEach(m => m.remove()); } });
}

// ─── Init ───────────────────────────────────────────────────
async function init() {
  applyTheme(state.theme);
  const savedLocale = localStorage.getItem('nexus_locale') || 'en';
  state.locale = savedLocale;
  setLocale(savedLocale);
  if (state.batteryMode) { document.body.classList.add('battery-mode'); $('#batterySaver').classList.add('active'); }
  setupListeners();
  await loadSession();
  // Handle reset-password hash
  if (location.hash.startsWith('#reset/')) {
    const token = location.hash.replace('#reset/', '').split('?')[0];
    showAuthForm('reset');
    $('#resetToken').value = token;
  }
  // Handle referral in URL
  const ref = new URLSearchParams(location.search).get('ref');
  if (ref && !state.user) { /* stored for registration */ }
  navigate('catalog');
}

init();
