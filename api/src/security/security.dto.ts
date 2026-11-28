import { IsBoolean, IsIn, IsNumber, IsObject, IsOptional, IsString, MaxLength } from 'class-validator';

export class CollectDto {
  @IsIn(['login', 'register', 'forgot', 'test']) action!: string;
  /** Signaux des moteurs (BloumeID, ThumbmarkJS, FingerprintJS, identifiants de requête serveur) — validés champ par champ dans le service. */
  @IsObject() signals!: Record<string, unknown>;
}

export class CheckDto {
  @IsIn(['login', 'register', 'forgot']) action!: string;
  @IsOptional() @IsString() @MaxLength(100) token?: string;
  @IsOptional() @IsString() @MaxLength(60) ip?: string;
  @IsOptional() @IsString() @MaxLength(200) email?: string;
  @IsOptional() @IsString() @MaxLength(100) user_id?: string;
  @IsOptional() @IsString() @MaxLength(20) role?: string;
}

export class LinkDto {
  @IsString() @MaxLength(100) event_id!: string;
  @IsString() @MaxLength(100) user_id!: string;
  @IsString() @MaxLength(200) email!: string;
}

export class BanDto {
  @IsBoolean() banned!: boolean;
  @IsOptional() @IsString() @MaxLength(200) note?: string;
}

export class SettingsDto {
  @IsOptional() @IsIn(['monitor', 'enforce']) mode?: string;
  @IsOptional() @IsBoolean() protectLogin?: boolean;
  @IsOptional() @IsBoolean() protectRegister?: boolean;
  @IsOptional() @IsBoolean() protectForgot?: boolean;
  @IsOptional() @IsBoolean() requireToken?: boolean;
  @IsOptional() @IsBoolean() failOpen?: boolean;
  @IsOptional() @IsBoolean() exemptAdmins?: boolean;
  @IsOptional() @IsNumber() blockThreshold?: number;
  @IsOptional() @IsNumber() flagThreshold?: number;
  @IsOptional() @IsBoolean() blockBots?: boolean;
  @IsOptional() @IsBoolean() blockTampering?: boolean;
  @IsOptional() @IsBoolean() blockVpn?: boolean;
  @IsOptional() @IsNumber() maxAccountsPerDevice?: number;
  @IsOptional() @IsNumber() maxSignupsPerDeviceDay?: number;
  @IsOptional() @IsBoolean() showBadge?: boolean;
  @IsOptional() @IsNumber() retentionDays?: number;
  @IsOptional() @IsBoolean() engineBloumeid?: boolean;
  @IsOptional() @IsBoolean() engineThumbmark?: boolean;
  @IsOptional() @IsBoolean() engineFingerprintjs?: boolean;
  @IsOptional() @IsBoolean() bloumeidServerEnabled?: boolean;
  @IsOptional() @IsString() @MaxLength(300) bloumeidEndpoint?: string;
  @IsOptional() @IsString() @MaxLength(300) bloumeidPublicKey?: string;
  @IsOptional() @IsString() @MaxLength(300) bloumeidSecretKey?: string;
  @IsOptional() @IsBoolean() fpProEnabled?: boolean;
  @IsOptional() @IsString() @MaxLength(300) fpProPublicKey?: string;
  @IsOptional() @IsString() @MaxLength(300) fpProSecretKey?: string;
  @IsOptional() @IsIn(['eu', 'us', 'ap']) fpProRegion?: string;
}
