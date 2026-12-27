export interface SocialAccount {
  id: number
  provider: string
  name: string
}

export interface SocialAccountProvider {
  name: string
  login_url: string
}

export interface PaperlessUserProfile {
  email?: string
  password?: string
  first_name?: string
  last_name?: string
  auth_token?: string
  social_accounts?: SocialAccount[]
  has_usable_password?: boolean
  is_mfa_enabled?: boolean
  is_totp_enabled?: boolean
  security_keys?: SecurityKey[]
}

export interface TotpSettings {
  url: string
  qr_svg: string
  secret: string
}

export interface TotpActivationResponse {
  success: boolean
  recovery_codes: string[] | null
}

export interface SecurityKey {
  passwordless: boolean
  id: number
  name: string
}

export interface SecurityKeyCreationOptions {
  data: {
    creation_options: {
      publicKey: PublicKeyCredentialCreationOptionsJSON
    }
  }
}

export interface SecurityKeyRequestOptions {
  data: {
    request_options: {
      publicKey: PublicKeyCredentialRequestOptionsJSON
    }
  }
}

export interface SecurityKeyResponse {
  data: Pick<SecurityKey, 'id' | 'name'>
}

export interface SecurityKeyRegistrationResponse extends SecurityKeyResponse {
  meta: {
    recovery_codes?: string[]
  }
}
