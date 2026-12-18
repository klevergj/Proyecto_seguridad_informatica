import { Component } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { SafeUserError } from '../../models/app-error.model';
import { AuditLoggerService } from '../../services/audit-logger.service';
import { AuthService, AuthSession, BankAccountSummary } from '../../services/auth.service';
import { ErrorHandlerService } from '../../services/error-handler.service';

@Component({
  selector: 'app-login',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './login.component.html',
  styleUrl: './login.component.css',
})
export class LoginComponent {
  email = 'cliente@banco.local';
  credentialInput = '';
  isSubmitting = false;

  session: AuthSession | null = null;
  accountSummary: BankAccountSummary | null = null;
  adminPanelGranted = false;

  safeError: SafeUserError | null = null;
  statusNotice = '';

  constructor(
    private readonly authService: AuthService,
    private readonly errorHandler: ErrorHandlerService,
    readonly auditLogger: AuditLoggerService,
  ) {}

  async onSubmitLogin(): Promise<void> {
    this.resetAlerts();
    this.isSubmitting = true;

    try {
      this.session = await this.authService.login(this.email, this.credentialInput);
      this.accountSummary = this.authService.getBalanceForCurrentSession();
      this.adminPanelGranted = this.authService.validateAccess(this.session.token);
      this.statusNotice = `Sesión iniciada de forma segura como ${this.session.user}.`;
      this.credentialInput = '';
    } catch (error: unknown) {
      this.session = null;
      this.accountSummary = null;
      this.adminPanelGranted = false;
      this.safeError = this.errorHandler.toSafeUserError(error, 'LOGIN_SUBMIT');
    } finally {
      this.isSubmitting = false;
    }
  }

  simulateDatabaseError(): void {
    this.resetAlerts();

    try {
      this.authService.simulateDatabaseCrash();
    } catch (error: unknown) {
      // CWE-209 remediado: nunca se exponen stack traces, rutas ni consultas SQL al cliente
      this.safeError = this.errorHandler.toSafeUserError(error, 'BALANCE_DB_QUERY');
    }
  }

  simulateAuthServiceOutage(): void {
    this.resetAlerts();

    // CWE-390 remediado: fallo de integridad se registra y anula sesión sin silenciar
    const sessionValid = this.authService.verifySessionIntegrity('{corrupted-json');

    // CWE-636 remediado (Fail-Closed): ante caída de Auth, validateAccess retorna false
    const hasAdminAccess = this.authService.validateAccess('SIMULATE_AUTH_OUTAGE');
    this.adminPanelGranted = sessionValid && hasAdminAccess;

    if (!this.adminPanelGranted) {
      this.session = null;
      this.accountSummary = null;
      this.statusNotice =
        'Fail-Closed activado: el servicio de identidad falló y el acceso administrativo fue denegado y auditado.';
    }
  }

  consultBalance(): void {
    this.resetAlerts();

    try {
      this.accountSummary = this.authService.getBalanceForCurrentSession();
      this.statusNotice = 'Saldo bancario consultado de forma segura.';
    } catch (error: unknown) {
      this.safeError = this.errorHandler.toSafeUserError(error, 'BALANCE_INQUIRY');
    }
  }

  logout(): void {
    this.authService.logout();
    this.session = null;
    this.accountSummary = null;
    this.adminPanelGranted = false;
    this.credentialInput = '';
    this.resetAlerts();
    this.statusNotice = 'Sesión finalizada correctamente.';
  }

  private resetAlerts(): void {
    this.safeError = null;
    this.statusNotice = '';
  }
}
