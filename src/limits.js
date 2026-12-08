// Small in-memory limiters. The proxy is a single process; if it is ever scaled out, move these to Redis.

/** Fixed-window counter: allow `max` hits per `windowMs` per key. */
export class RateLimiter {
  constructor(max, windowMs) {
    this.max = max;
    this.windowMs = windowMs;
    this.hits = new Map();
  }
  take(key, now = Date.now()) {
    const e = this.hits.get(key);
    if (!e || now - e.start >= this.windowMs) {
      this.hits.set(key, { start: now, count: 1 });
      return true;
    }
    if (e.count >= this.max) return false;
    e.count++;
    return true;
  }
  sweep(now = Date.now()) {
    for (const [k, e] of this.hits) if (now - e.start >= this.windowMs) this.hits.delete(k);
  }
}

/** Rolling byte budget per key (e.g. per user per hour). */
export class ByteBudget {
  constructor(maxBytes, windowMs) {
    this.maxBytes = maxBytes;
    this.windowMs = windowMs;
    this.used = new Map();
  }
  add(key, bytes, now = Date.now()) {
    let e = this.used.get(key);
    if (!e || now - e.start >= this.windowMs) {
      e = { start: now, bytes: 0 };
      this.used.set(key, e);
    }
    e.bytes += bytes;
    return e.bytes <= this.maxBytes;
  }
  exceeded(key, now = Date.now()) {
    const e = this.used.get(key);
    return !!e && now - e.start < this.windowMs && e.bytes > this.maxBytes;
  }
  sweep(now = Date.now()) {
    for (const [k, e] of this.used) if (now - e.start >= this.windowMs) this.used.delete(k);
  }
}

/** Counts open things per key with a cap. */
export class Counter {
  constructor() {
    this.counts = new Map();
  }
  get(key) {
    return this.counts.get(key) ?? 0;
  }
  inc(key) {
    this.counts.set(key, this.get(key) + 1);
  }
  dec(key) {
    const n = this.get(key) - 1;
    if (n <= 0) this.counts.delete(key);
    else this.counts.set(key, n);
  }
  get size() {
    return this.counts.size;
  }
}
