import { TestBed } from '@angular/core/testing';
import { App } from './app';
import { AuthService } from './services/auth.service';
import { ErrorHandlerService } from './services/error-handler.service';

describe('App (proyecto-seguro)', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [App],
    }).compileComponents();
  });

  it('should create the app', () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    expect(app).toBeTruthy();
  });

  it('should render secure banking portal heading', async () => {
    const fixture = TestBed.createComponent(App);
    await fixture.whenStable();
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('h1')?.textContent).toContain('Portal Seguro');
  });

  it('should enforce Fail-Closed when auth service fails', () => {
    const authService = TestBed.inject(AuthService);
    expect(authService.validateAccess('SIMULATE_AUTH_OUTAGE')).toBe(false);
    expect(authService.validateAccess('invalid-token')).toBe(false);
  });

  it('should reject malformed session payload without silencing errors', () => {
    const authService = TestBed.inject(AuthService);
    expect(authService.verifySessionIntegrity('{corrupted-json')).toBe(false);
  });

  it('should sanitize database errors without leaking stack traces or SQL', () => {
    const authService = TestBed.inject(AuthService);
    const errorHandler = TestBed.inject(ErrorHandlerService);

    let captured: unknown;
    try {
      authService.simulateDatabaseCrash();
    } catch (error: unknown) {
      captured = error;
    }

    const safeError = errorHandler.toSafeUserError(captured, 'TEST_DB_FAILURE');
    expect(safeError.code).toBe('DB_CONNECTION_ERROR');
    expect(safeError.correlationId).toMatch(/^ERR-/);
    expect(safeError.publicMessage).not.toContain('SELECT');
    expect(safeError.publicMessage).not.toContain('postgresql://');
  });
});
