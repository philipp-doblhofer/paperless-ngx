import { HttpClient } from '@angular/common/http'
import { inject, Injectable } from '@angular/core'
import { from, Observable, switchMap } from 'rxjs'
import { environment } from 'src/environments/environment'
import {
  PaperlessUserProfile,
  SecurityKeyCreationOptions,
  SecurityKeyRegistrationResponse,
  SecurityKeyRequestOptions,
  SecurityKeyResponse,
  SocialAccountProvider,
  TotpActivationResponse,
  TotpSettings,
} from '../data/user-profile'

@Injectable({
  providedIn: 'root',
})
export class ProfileService {
  private http = inject(HttpClient)

  private endpoint = 'profile'

  get(): Observable<PaperlessUserProfile> {
    return this.http.get<PaperlessUserProfile>(
      `${environment.apiBaseUrl}${this.endpoint}/`
    )
  }

  update(profile: PaperlessUserProfile): Observable<PaperlessUserProfile> {
    return this.http.patch<PaperlessUserProfile>(
      `${environment.apiBaseUrl}${this.endpoint}/`,
      profile
    )
  }

  generateAuthToken(): Observable<string> {
    return this.http.post<string>(
      `${environment.apiBaseUrl}${this.endpoint}/generate_auth_token/`,
      {}
    )
  }

  disconnectSocialAccount(id: number): Observable<number> {
    return this.http.post<number>(
      `${environment.apiBaseUrl}${this.endpoint}/disconnect_social_account/`,
      { id: id }
    )
  }

  getSocialAccountProviders(): Observable<SocialAccountProvider[]> {
    return this.http.get<SocialAccountProvider[]>(
      `${environment.apiBaseUrl}${this.endpoint}/social_account_providers/`
    )
  }

  getTotpSettings(): Observable<TotpSettings> {
    return this.http.get<TotpSettings>(
      `${environment.apiBaseUrl}${this.endpoint}/totp/`
    )
  }

  activateTotp(
    totpSecret: string,
    totpCode: string
  ): Observable<TotpActivationResponse> {
    return this.http.post<TotpActivationResponse>(
      `${environment.apiBaseUrl}${this.endpoint}/totp/`,
      {
        secret: totpSecret,
        code: totpCode,
      }
    )
  }

  deactivateTotp(): Observable<boolean> {
    return this.http.delete<boolean>(
      `${environment.apiBaseUrl}${this.endpoint}/totp/`,
      {}
    )
  }

  addSecurityKey(
    name: string,
    passwordless: boolean
  ): Observable<SecurityKeyRegistrationResponse> {
    const url = `${environment.apiBaseUrl}${this.endpoint}/webauthn/`
    return this.http
      .get<SecurityKeyCreationOptions>(
        passwordless ? `${url}?passwordless=true` : url
      )
      .pipe(
        switchMap(({ data }) =>
          from(
            navigator.credentials.create({
              publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(
                data.creation_options.publicKey
              ),
            })
          )
        ),
        switchMap((credential: PublicKeyCredential) =>
          this.http.post<SecurityKeyRegistrationResponse>(url, {
            name,
            passwordless,
            credential: credential.toJSON(),
          })
        )
      )
  }

  renameSecurityKey(id: number, name: string): Observable<SecurityKeyResponse> {
    return this.http.put<SecurityKeyResponse>(
      `${environment.apiBaseUrl}${this.endpoint}/webauthn/`,
      { id, name }
    )
  }

  removeSecurityKey(id: number): Observable<unknown> {
    return this.http.delete(
      `${environment.apiBaseUrl}${this.endpoint}/webauthn/`,
      {
        body: { authenticators: [id] },
      }
    )
  }

  reauthenticatePassword(password: string): Observable<unknown> {
    return this.http.post(
      `${environment.apiBaseUrl}${this.endpoint}/reauthenticate/password/`,
      { password }
    )
  }

  reauthenticateCode(code: string): Observable<unknown> {
    return this.http.post(
      `${environment.apiBaseUrl}${this.endpoint}/reauthenticate/totp/`,
      { code }
    )
  }

  reauthenticateKey(): Observable<unknown> {
    const url = `${environment.apiBaseUrl}${this.endpoint}/reauthenticate/webauthn/`
    return this.http.get<SecurityKeyRequestOptions>(url).pipe(
      switchMap(({ data }) =>
        from(
          navigator.credentials.get({
            publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(
              data.request_options.publicKey
            ),
          })
        )
      ),
      switchMap((credential: PublicKeyCredential) =>
        this.http.post(url, { credential: credential.toJSON() })
      )
    )
  }
}
