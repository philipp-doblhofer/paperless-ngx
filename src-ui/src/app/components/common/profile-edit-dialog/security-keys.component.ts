import { NgTemplateOutlet } from '@angular/common'
import {
  Component,
  DestroyRef,
  inject,
  input,
  model,
  signal,
} from '@angular/core'
import { takeUntilDestroyed } from '@angular/core/rxjs-interop'
import { Observable } from 'rxjs'
import { SecurityKey } from 'src/app/data/user-profile'
import { ProfileService } from 'src/app/services/profile.service'
import { ToastService } from 'src/app/services/toast.service'
import { ConfirmButtonComponent } from '../confirm-button/confirm-button.component'

@Component({
  selector: 'pngx-security-keys',
  templateUrl: './security-keys.component.html',
  imports: [ConfirmButtonComponent, NgTemplateOutlet],
})
export class SecurityKeysComponent {
  private profile = inject(ProfileService)
  private toast = inject(ToastService)
  private destroyRef = inject(DestroyRef)
  readonly totpEnabled = input(false)
  readonly hasPassword = input(false)
  readonly keys = model<SecurityKey[]>([])
  readonly recoveryCodes = model<string[] | null>(null)
  readonly passwordless = signal(false)
  readonly busy = signal(false)
  readonly editing = signal<Partial<SecurityKey> | null>(null)
  readonly name = signal('')
  readonly supported =
    typeof PublicKeyCredential !== 'undefined' &&
    !!PublicKeyCredential.parseCreationOptionsFromJSON &&
    !!PublicKeyCredential.parseRequestOptionsFromJSON &&
    !!PublicKeyCredential.prototype.toJSON
  readonly pending = signal<(() => void) | null>(null)

  private run<T>(request: Observable<T>, success: (value: T) => void) {
    this.busy.set(true)
    request.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (value) => {
        this.busy.set(false)
        success(value)
      },
      error: (error) => {
        this.busy.set(false)
        if (error.status === 401 && error.error?.meta?.is_authenticated) {
          this.pending.set(() => this.run(request, success))
        } else if (error.name === 'NotAllowedError') {
          this.toast.showInfo(
            $localize`Security key request cancelled or timed out.`
          )
        } else {
          this.toast.showError(
            error.error?.errors?.[0]?.message ??
              $localize`Security key request failed.`
          )
        }
      },
    })
  }

  verify(method: 'password' | 'code' | 'key', field?: HTMLInputElement) {
    if (this.busy() || (field && !field.value)) return
    const request =
      method === 'key'
        ? this.profile.reauthenticateKey()
        : method === 'code'
          ? this.profile.reauthenticateCode(field.value)
          : this.profile.reauthenticatePassword(field.value)
    if (field) field.value = ''
    this.run(request, () => {
      const retry = this.pending()
      this.pending.set(null)
      retry?.()
    })
  }

  edit(key?: SecurityKey) {
    this.passwordless.set(false)
    this.editing.set(key ?? {})
    this.name.set(key?.name ?? '')
  }

  save() {
    const name = this.name().trim()
    if (!name || this.busy() || this.pending()) return
    const key = this.editing()
    if (key.id) {
      this.run(this.profile.renameSecurityKey(key.id, name), ({ data }) => {
        this.keys.update((keys) =>
          keys.map((k) => (k.id === data.id ? { ...k, name: data.name } : k))
        )
        this.editing.set(null)
        this.toast.showSuccess($localize`Security key renamed`)
      })
    } else {
      const passwordless = this.passwordless()
      this.run(
        this.profile.addSecurityKey(name, passwordless),
        ({ data, meta }) => {
          if (meta?.recovery_codes?.length)
            this.recoveryCodes.set(meta.recovery_codes)
          this.keys.update((keys) => [
            ...keys,
            { id: data.id, name: data.name, passwordless },
          ])
          this.editing.set(null)
          this.toast.showSuccess($localize`Security key added`)
        }
      )
    }
  }

  remove(key: SecurityKey) {
    this.run(this.profile.removeSecurityKey(key.id), () => {
      this.keys.update((keys) => keys.filter((k) => k.id !== key.id))
      if (!this.keys().length && !this.totpEnabled())
        this.recoveryCodes.set(null)
      this.toast.showSuccess($localize`Security key removed`)
    })
  }
}
