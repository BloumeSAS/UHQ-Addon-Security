/** Adresse de l'appelant : la DERNIÈRE valeur de X-Forwarded-For (écrite par le panel ou le reverse proxy), jamais celles envoyées avant. */
export function clientAddress(req: { headers: Record<string, unknown>; socket: { remoteAddress?: string } }): string {
  const fwd = String(req.headers['x-forwarded-for'] ?? '').split(',').pop()!.trim();
  return fwd || String(req.socket.remoteAddress ?? '');
}

/** Fenêtre fixe par adresse, en mémoire et bornée. */
export class RateLimit {
  private readonly seen = new Map<string, { n: number; at: number }>();

  constructor(private readonly max: number, private readonly windowMs: number) {}

  allow(key: string, now = Date.now()): boolean {
    const e = this.seen.get(key);
    if (e && now - e.at < this.windowMs) return ++e.n <= this.max;
    this.seen.delete(key);
    if (this.seen.size >= 10_000) this.seen.delete(this.seen.keys().next().value!);
    this.seen.set(key, { n: 1, at: now });
    return true;
  }
}
