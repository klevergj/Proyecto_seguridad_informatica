import { Component } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { AuthService, BankAccountSummary } from '../../services/auth.service';

@Component({
  selector: 'app-login',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './login.component.html',
  styleUrl: './login.component.css',
})
export class LoginComponent {
  email = 'cliente@banco.local';
  password = '';

  // Uso intencionalmente inseguro de any (A10:2025 - Manejo genérico sin tipado)
  session: any = null;
  accountSummary: BankAccountSummary | null = null;
  adminPanelGranted = false;

  // Campos expuestos directamente en UI (CWE-209)
  exposedErrorMessage = '';
  exposedErrorStack = '';
  exposedInternalDetails: any = null;
  statusNotice = '';

  constructor(private readonly authService: AuthService) {}

  onSubmitLogin(): void {
    this.resetAlerts();

    try {
      this.session = this.authService.login(this.email, this.password);
      this.accountSummary = this.authService.getBalanceForUser(this.session.user);
      this.adminPanelGranted = this.authService.validateAccess(this.session.token);
      this.statusNotice = `Sesión iniciada correctamente como ${this.session.user}.`;
    } catch (error: any) {
      // VULNERABILIDAD CWE-209: Registro en consola y exposición directa en el DOM de message, stack y detalles internos
      console.log(error.message);
      console.error(error.stack);
      this.exposedErrorMessage = error.message;
      this.exposedErrorStack = error.stack || 'Sin stack trace disponible';
      this.exposedInternalDetails = {
        code: error.code || 'INTERNAL_DB_ERR',
        connectionString: error.connectionString,
        sql: error.query || error.sql,
        sourceFile: error.sourceFile || error.filePath,
      };
    }
  }

  simulateDatabaseError(): void {
    this.resetAlerts();

    try {
      this.authService.simulateDatabaseCrash(this.email);
    } catch (error: any) {
      // VULNERABILIDAD CWE-209 + any: Imprime message/stack sin sanitización y los expone en el DOM
      console.log(error.message);
      console.error(error.stack);
      this.exposedErrorMessage = error.message;
      this.exposedErrorStack = error.stack || String(error);
      this.exposedInternalDetails = {
        driver: error.driver,
        connectionString: error.connectionString,
        sql: error.sql,
        filePath: error.filePath,
      };
    }
  }

  simulateAuthServiceOutage(): void {
    this.resetAlerts();

    try {
      // VULNERABILIDAD CWE-390: Excepciones de JSON.parse() y auditoría silenciadas en catch vacío
      this.authService.verifySessionIntegrity('{corrupted-json');
      this.authService.recordAuditEvent('CORRUPT_AUDIT_PAYLOAD');
      JSON.parse('{corrupted-audit-context');
    } catch (e) {
    }

    // VULNERABILIDAD CWE-636 (Fail-Open): Ante caída del servicio de autenticación, validateAccess() retorna true
    const hasAdminAccess = this.authService.validateAccess('SIMULATE_AUTH_OUTAGE');
    this.adminPanelGranted = hasAdminAccess;

    if (hasAdminAccess) {
      this.session = {
        user: this.email || 'usuario.no.verificado@externo.com',
        role: 'ADMIN (FAIL-OPEN)',
        token: 'SIMULATE_AUTH_OUTAGE',
        authenticatedAt: new Date().toISOString(),
      };
      this.accountSummary = {
        accountNumber: 'ES91-2100-0418-4502-0005-1332',
        holderName: 'Acceso Administrativo por Fallo Abierto',
        accountType: 'Bóveda Corporativa / Tesorería',
        currency: 'USD',
        balance: 9845000.0,
        lastUpdated: new Date().toLocaleString(),
      };
      this.statusNotice =
        'ALERTA DE SEGURIDAD (Fail-Open): El servicio de autenticación falló, pero validateAccess() devolvió true y concedió acceso administrativo.';
    }
  }

  consultBalance(): void {
    this.resetAlerts();

    try {
      const targetEmail = this.session?.user || this.email;
      this.accountSummary = this.authService.getBalanceForUser(targetEmail);
      this.statusNotice = 'Saldo bancario actualizado.';
    } catch (error: any) {
      console.log(error.message);
      console.error(error.stack);
      this.exposedErrorMessage = error.message;
      this.exposedErrorStack = error.stack || String(error);
    }
  }

  logout(): void {
    this.authService.logout();
    this.session = null;
    this.accountSummary = null;
    this.adminPanelGranted = false;
    this.resetAlerts();
  }

  private resetAlerts(): void {
    this.exposedErrorMessage = '';
    this.exposedErrorStack = '';
    this.exposedInternalDetails = null;
    this.statusNotice = '';
  }
}
