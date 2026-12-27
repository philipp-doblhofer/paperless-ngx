import { provideHttpClient } from '@angular/common/http'
import {
  HttpTestingController,
  provideHttpClientTesting,
} from '@angular/common/http/testing'
import { ComponentFixture, TestBed } from '@angular/core/testing'
import { ToastService } from 'src/app/services/toast.service'
import { environment } from 'src/environments/environment'
import { SecurityKeysComponent } from './security-keys.component'

describe('SecurityKeysComponent', () => {
  const base = environment.apiBaseUrl + 'profile/'
  const endpoint = base + 'webauthn/'
  const key = { id: 42, name: 'Office', passwordless: false }
  let http: HttpTestingController
  let fixture: ComponentFixture<SecurityKeysComponent>
  let component: SecurityKeysComponent
  const create = jest.fn()
  const get = jest.fn()
  const originalCredential = Object.getOwnPropertyDescriptor(
    window,
    'PublicKeyCredential'
  )
  const originalCredentials = Object.getOwnPropertyDescriptor(
    navigator,
    'credentials'
  )

  beforeEach(() => {
    Object.defineProperty(window, 'PublicKeyCredential', {
      configurable: true,
      value: {
        parseCreationOptionsFromJSON: (options) => options,
        parseRequestOptionsFromJSON: (options) => options,
        prototype: { toJSON: jest.fn() },
      },
    })
    Object.defineProperty(navigator, 'credentials', {
      configurable: true,
      value: { create, get },
    })
    TestBed.configureTestingModule({
      imports: [SecurityKeysComponent],
      providers: [provideHttpClient(), provideHttpClientTesting()],
    })
    http = TestBed.inject(HttpTestingController)
    fixture = TestBed.createComponent(SecurityKeysComponent)
    component = fixture.componentInstance
    fixture.componentRef.setInput('hasPassword', true)
    fixture.detectChanges()
  })

  afterEach(() => {
    if (originalCredential)
      Object.defineProperty(window, 'PublicKeyCredential', originalCredential)
    else Reflect.deleteProperty(window, 'PublicKeyCredential')
    if (originalCredentials)
      Object.defineProperty(navigator, 'credentials', originalCredentials)
    else Reflect.deleteProperty(navigator, 'credentials')
    http.verify()
  })

  it.each([[], [key]].map((keys) => ({ keys })))(
    'appends a draft to $keys and discards it on cancel',
    ({ keys }) => {
      component.keys.set(keys)
      fixture.detectChanges()
      const root: HTMLElement = fixture.nativeElement
      root.querySelector<HTMLButtonElement>('.btn-outline-primary').click()
      fixture.detectChanges()
      const rows = () =>
        root.querySelectorAll('.list-group.mb-2 > .list-group-item')
      expect(rows()).toHaveLength(keys.length + 1)
      const draft = rows()[keys.length]
      expect(draft.querySelector('label').textContent).toContain(
        'Passwordless sign-in'
      )
      const [save, cancel] = Array.from(draft.querySelectorAll('button'))
      expect(save.textContent).toContain('Save')
      expect(save.disabled).toBe(true)
      const input = draft.querySelector('input')
      input.value = 'Home'
      input.dispatchEvent(new Event('input'))
      fixture.detectChanges()
      expect(save.disabled).toBe(false)
      expect(cancel.textContent).toContain('Cancel')
      cancel.click()
      fixture.detectChanges()
      expect(rows()).toHaveLength(keys.length)
      expect(component.keys()).toEqual(keys)
    }
  )

  it('renames in place without offering a mode change', () => {
    component.keys.set([key])
    fixture.detectChanges()
    const root: HTMLElement = fixture.nativeElement
    root.querySelector<HTMLButtonElement>('.list-group-item button').click()
    fixture.detectChanges()
    expect(root.querySelectorAll('.list-group-item')).toHaveLength(1)
    expect(root.querySelector('input').value).toBe(key.name)
    expect(root.querySelector('input[type=checkbox]')).toBeNull()
    root.querySelector<HTMLButtonElement>('.btn-outline-secondary').click()
    fixture.detectChanges()
    expect(root.querySelector('.list-group-item').textContent).toContain(
      key.name
    )
  })

  it('resumes key registration after verification', async () => {
    component.edit()
    component.name.set(' Office ')
    component.save()
    http
      .expectOne(endpoint)
      .flush(
        { meta: { is_authenticated: true } },
        { status: 401, statusText: 'Unauthorized' }
      )
    fixture.detectChanges()
    const field = fixture.nativeElement.querySelector('input[type=password]')
    field.value = 'testpassword'
    component.verify('password', field)
    expect(field.value).toBe('')
    const verify = http.expectOne(base + 'reauthenticate/password/')
    expect(verify.request.body).toEqual({ password: 'testpassword' })
    verify.flush({})
    create.mockResolvedValueOnce({ toJSON: () => ({ id: 'credential' }) })
    const options = { challenge: 'challenge' }
    http
      .expectOne(endpoint)
      .flush({ data: { creation_options: { publicKey: options } } })
    await Promise.resolve()
    expect(create).toHaveBeenCalledWith({ publicKey: options })
    const req = http.expectOne(endpoint)
    expect(req.request.method).toBe('POST')
    expect(req.request.body).toEqual({
      name: 'Office',
      passwordless: false,
      credential: { id: 'credential' },
    })
    req.flush({ data: key, meta: { recovery_codes: ['12345678'] } })
    expect(component.recoveryCodes()).toEqual(['12345678'])
    http.expectNone(
      environment.apiBaseUrl +
        'auth/headless/browser/v1/account/authenticators/recovery-codes'
    )
    expect(component.keys()).toEqual([key])
    expect(component.busy()).toBe(false)
  })

  it('requests a discoverable credential only when the user opts in', async () => {
    component.edit()
    fixture.detectChanges()
    fixture.nativeElement.querySelector('#passwordless').click()
    component.name.set('Phone')
    component.save()
    create.mockResolvedValueOnce({ toJSON: () => ({ id: 'passkey' }) })
    http.expectOne(endpoint + '?passwordless=true').flush({
      data: { creation_options: { publicKey: {} } },
    })
    await Promise.resolve()
    const req = http.expectOne(endpoint)
    expect(req.request.body.passwordless).toBe(true)
    req.flush({
      data: { id: 5, name: 'Phone' },
    })
    expect(component.keys()[0].passwordless).toBe(true)
    component.edit()
    expect(component.passwordless()).toBe(false)
  })

  it('supports renaming and removing keys', () => {
    component.keys.set([key])
    expect(component.keys()).toEqual([key])
    component.edit(component.keys()[0])
    component.name.set('Home')
    component.save()
    const rename = http.expectOne(endpoint)
    expect(rename.request.method).toBe('PUT')
    expect(rename.request.body).toEqual({ id: 42, name: 'Home' })
    rename.flush({ data: { ...key, name: 'Home' } })
    expect(component.keys()[0].name).toBe('Home')
    component.recoveryCodes.set(['12345678'])
    component.remove(component.keys()[0])
    const remove = http.expectOne(endpoint)
    expect(remove.request.method).toBe('DELETE')
    expect(remove.request.body).toEqual({ authenticators: [42] })
    remove.flush({})
    expect(component.recoveryCodes()).toBeNull()
    expect(component.keys()).toEqual([])
  })

  it('can reauthenticate with an existing key', async () => {
    component.keys.set([key])
    component.remove(key)
    http
      .expectOne(endpoint)
      .flush(
        { meta: { is_authenticated: true } },
        { status: 401, statusText: 'Unauthorized' }
      )
    get.mockResolvedValueOnce({ toJSON: () => ({ id: 'assertion' }) })
    component.verify('key')
    const url = base + 'reauthenticate/webauthn/'
    http.expectOne(url).flush({
      data: { request_options: { publicKey: { challenge: 'challenge' } } },
    })
    await Promise.resolve()
    const req = http.expectOne(url)
    expect(req.request.body).toEqual({ credential: { id: 'assertion' } })
    req.flush({})
    const retry = http.expectOne(endpoint)
    expect(retry.request.method).toBe('DELETE')
    expect(retry.request.body).toEqual({ authenticators: [key.id] })
    retry.flush({})
    expect(component.keys()).toEqual([])
    expect(component.pending()).toBeNull()
  })

  it('leaves enrollment available after cancellation', async () => {
    const toast = jest.spyOn(TestBed.inject(ToastService), 'showInfo')
    create.mockRejectedValueOnce(
      new DOMException('Cancelled', 'NotAllowedError')
    )
    component.edit()
    component.name.set('Office')
    component.save()
    http
      .expectOne(endpoint)
      .flush({ data: { creation_options: { publicKey: {} } } })
    await Promise.resolve()
    expect(toast).toHaveBeenCalled()
    expect(component.keys()).toEqual([])
    expect(component.busy()).toBe(false)
  })
})
