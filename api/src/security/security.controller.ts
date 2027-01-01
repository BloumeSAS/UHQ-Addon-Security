import { Body, Controller, Get, Headers, HttpCode, HttpException, Param, Post, Put, Query, Req } from '@nestjs/common';
import { Request } from 'express';
import { PanelAuthService } from '../auth/panel-auth.service';
import { BanDto, CheckDto, CollectDto, LinkDto, SettingsDto } from './security.dto';
import { SecurityService } from './security.service';
import { clientAddress, RateLimit } from '../common/rate-limit';

@Controller('api')
export class SecurityController {
  /** La collecte est publique : bornée par adresse (large, plusieurs personnes peuvent partager la même). */
  private readonly collectLimit = new RateLimit(60, 60_000);

  constructor(private readonly svc: SecurityService, private readonly auth: PanelAuthService) {}

  // ─── Public (SDK chargé par les pages de connexion / inscription) ────────────

  @Get('public/config')
  config() {
    return this.svc.publicConfig();
  }

  /** Signaux du navigateur → jeton à usage unique (10 min) que le panel vérifie au login / à l'inscription. */
  @Post('public/collect')
  @HttpCode(200)
  collect(@Body() dto: CollectDto, @Req() req: Request) {
    if (!this.collectLimit.allow(clientAddress(req))) throw new HttpException('Trop de demandes', 429);
    return this.svc.collect(dto);
  }

  // ─── Utilisateur connecté ───────────────────────────────────────────────────

  @Get('me')
  async me(@Req() req: Request) {
    const user = await this.auth.authenticate(req);
    return { admin: user.role === 'ADMIN', devices: this.svc.myDevices(user.id), events: this.svc.events({ user_id: user.id, limit: 20 }).events.map((e) => ({ at: e.at, action: e.action, decision: e.decision, browser: e.browser, ip: e.ip })) };
  }

  // ─── Administration ─────────────────────────────────────────────────────────

  @Get('admin/overview')
  async overview(@Req() req: Request) {
    await this.auth.requireAdmin(req);
    return this.svc.overview();
  }

  @Get('admin/events')
  async events(@Req() req: Request, @Query('decision') decision?: string, @Query('action') action?: string, @Query('q') q?: string, @Query('limit') limit?: string, @Query('offset') offset?: string) {
    await this.auth.requireAdmin(req);
    return this.svc.events({ decision, action, q: (typeof q === 'string' ? q.slice(0, 80) : undefined), limit: limit ? Number(limit) : undefined, offset: offset ? Number(offset) : undefined });
  }

  @Get('admin/devices')
  async devices(@Req() req: Request, @Query('q') q?: string, @Query('banned') banned?: string, @Query('limit') limit?: string, @Query('offset') offset?: string) {
    await this.auth.requireAdmin(req);
    return this.svc.devices({ q: (typeof q === 'string' ? q.slice(0, 80) : undefined), banned: banned === '1', limit: limit ? Number(limit) : undefined, offset: offset ? Number(offset) : undefined });
  }

  @Post('admin/devices/:id/ban')
  @HttpCode(200)
  async ban(@Req() req: Request, @Param('id') id: string, @Body() dto: BanDto) {
    await this.auth.requireAdmin(req);
    return { device: this.svc.ban(id, dto.banned, dto.note) };
  }

  /** Réglages : affichés et modifiés depuis le panel (Paramètres → Extensions → Sécurité). Secrets masqués. */
  @Get('settings')
  async settings(@Req() req: Request) {
    await this.auth.requireAdmin(req);
    return this.svc.settingsMasked();
  }

  @Put('settings')
  async updateSettings(@Req() req: Request, @Body() dto: SettingsDto) {
    await this.auth.requireAdmin(req);
    return this.svc.updateSettings(dto as any);
  }

  /**
   * Révélation d'un secret : appelée par le panel (POST /api/panel/addons/bundled/security/payments/reveal) APRÈS vérification
   * du mot de passe de l'admin — même chemin que les secrets d'Orders pour réutiliser ce mécanisme.
   */
  @Get('payments/settings/reveal')
  async reveal(@Req() req: Request, @Headers('x-panel-key') panelKey: string | undefined, @Query('key') key: string) {
    // Clé API du panel obligatoire : prouve que l'appel vient du panel, APRÈS sa vérification du mot de passe (pas d'un jeton admin seul).
    this.auth.requirePanelKey(panelKey);
    await this.auth.requireAdmin(req);
    return { value: this.svc.reveal(String(key ?? '')) };
  }

  // ─── Appels internes du panel (clé API du panel) ────────────────────────────

  @Get('internal/panel-config')
  panelConfig(@Headers('x-panel-key') key: string | undefined) {
    this.auth.requirePanelKey(key);
    return this.svc.panelConfig();
  }

  @Post('internal/check')
  @HttpCode(200)
  check(@Headers('x-panel-key') key: string | undefined, @Body() dto: CheckDto) {
    this.auth.requirePanelKey(key);
    return this.svc.check(dto);
  }

  @Post('internal/link')
  @HttpCode(200)
  link(@Headers('x-panel-key') key: string | undefined, @Body() dto: LinkDto) {
    this.auth.requirePanelKey(key);
    return { success: this.svc.link(dto.event_id, dto.user_id, dto.email) };
  }
}
