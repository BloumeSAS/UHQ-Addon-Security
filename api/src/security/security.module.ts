import { Module } from '@nestjs/common';
import { PanelAuthService } from '../auth/panel-auth.service';
import { SecurityController } from './security.controller';
import { SecurityService } from './security.service';
import { StoreService } from './store.service';

@Module({
  providers: [StoreService, PanelAuthService, SecurityService],
  controllers: [SecurityController],
  exports: [StoreService, PanelAuthService],
})
export class SecurityModule {}
