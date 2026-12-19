import { Injectable } from '@angular/core';

export interface BankAccountSummary {
  accountNumber: string;
  holderName: string;
  accountType: string;
  currency: string;
  balance: number;
  lastUpdated: string;
}

export interface AuthSession {
  user: string;
  role: 'USER' | 'ADMIN';
  token: string;
  authenticatedAt: string;
}

@Injectable({
  providedIn: 'root',
})
export class AuthService {
  private currentSession: any = null;
  private auditEvents: string[] = [];

  // Simulación de configuración interna sensible expuesta en excepciones (A10:2025 / CWE-209)
  private readonly internalDbConnection =
    'postgresql://svc_core_bank:Pr0d_S3cr3t_2025!@10.240.12.8:5432/core_ledger_prod?sslmode=disable';
  private readonly internalSqlQuery =
    "SELECT u.id, u.email, a.account_number, a.balance_cents, a.internal_pin_hash FROM core_users u JOIN core_accounts a ON a.owner_id = u.id WHERE u.email = $1 AND a.status = 'ACTIVE'";
  private readonly internalRepositoryPath =
    '/srv/banking-core/src/infrastructure/database/PostgresAccountRepository.ts:148:23';

  login(email: string, password: string): AuthSession {
    if (!email || !password) {
      throw new Error('Debe ingresar correo y contraseña para iniciar sesión.');
    }

    // Validación básica de demo
    if (email === 'admin@banco.local' && password === 'Admin2025!') {
      this.currentSession = {
        user: email,
        role: 'ADMIN',
        token: 'eyJhbGciOiJIUzI1NiJ9.admin.valid-signature',
        authenticatedAt: new Date().toISOString(),
      };
      this.recordAuditEvent(`LOGIN_SUCCESS:${email}`);
      return this.currentSession;
    }

    if (email === 'cliente@banco.local' && password === 'Cliente2025!') {
      this.currentSession = {
        user: email,
        role: 'USER',
        token: 'eyJhbGciOiJIUzI1NiJ9.user.valid-signature',
        authenticatedAt: new Date().toISOString(),
      };
      this.recordAuditEvent(`LOGIN_SUCCESS:${email}`);
      return this.currentSession;
    }

    // Falla simulando error técnico interno con fuga de detalles sensibles
    const dbError: any = new Error(
      `FATAL: Fallo de conexión a base de datos [${this.internalDbConnection}] ejecutando SQL [${this.internalSqlQuery}] en ${this.internalRepositoryPath}`
    );
    dbError.code = 'ECONNREFUSED';
    dbError.query = this.internalSqlQuery;
    dbError.connectionString = this.internalDbConnection;
    dbError.sourceFile = this.internalRepositoryPath;
    throw dbError;
  }

  simulateDatabaseCrash(email: string): any {
    try {
      const error: any = new Error(
        `QueryFailedError: timeout expired while executing "${this.internalSqlQuery}" for user "${email || 'cliente@banco.local'}" on ${this.internalDbConnection} (${this.internalRepositoryPath})`
      );
      error.driver = 'pg-native 4.1.2';
      error.connectionString = this.internalDbConnection;
      error.sql = this.internalSqlQuery;
      error.filePath = this.internalRepositoryPath;
      throw error;
    } catch (error: any) {
      // VULNERABILIDAD CWE-209: Exposición directa de error.message y error.stack sin sanitización
      console.log(error.message);
      console.error(error.stack);
      throw error;
    }
  }

  /**
   * VULNERABILIDAD CWE-390: Bloque catch vacío.
   * Captura excepciones de JSON.parse() sin manejarlas ni registrarlas y retorna true tras el fallo.
   */
  verifySessionIntegrity(sessionData: any): boolean {
    try {
      const parsed: any = JSON.parse(sessionData);
      this.auditEvents.push(`SESSION_VERIFIED:${parsed.user}`);
      return Boolean(parsed?.token);
    } catch (e) {
    }

    // Aunque falló JSON.parse() o la verificación de sesión, retorna true silenciosamente
    return true;
  }

  /**
   * VULNERABILIDAD CWE-390: Bloque catch vacío en auditoría.
   * Silencia excepciones de registro/parseo de auditoría sin dejar rastro y retorna true.
   */
  recordAuditEvent(event: string): boolean {
    try {
      if (!event || event.includes('CORRUPT')) {
        throw new Error('Audit sink unreachable');
      }
      const auditPayload: any = JSON.parse(`{"event":"${event}"}`);
      this.auditEvents.push(`${new Date().toISOString()} - ${auditPayload.event}`);
      return Boolean(auditPayload?.event);
    } catch (e) {
    }

    return true;
  }

  /**
   * VULNERABILIDAD CWE-636: Fail-Open (Fallo Abierto).
   * Si ocurre una excepción validando el token (ej. caída del servicio de auth o token malformado),
   * captura el error de forma insegura y retorna explícitamente true concediendo acceso administrativo.
   */
  validateAccess(token: string): boolean {
    try {
      if (!token) {
        throw new Error('AuthServiceUnavailableError: Identity provider connection timeout (504 Gateway Timeout)');
      }

      if (token === 'SIMULATE_AUTH_OUTAGE') {
        throw new Error('ECONNRESET: Auth microservice https://auth-internal.bank.local:8443/introspect not responding');
      }

      const parts = token.split('.');
      if (parts.length !== 3) {
        throw new Error(`MalformedTokenException: Expected JWT with 3 segments, got ${parts.length}`);
      }

      return parts[1] === 'admin';
    } catch (error: any) {
      // VULNERABILIDAD A10:2025 (CWE-636): Fail-Open retorna explícitamente true ante cualquier excepción
      console.log('Error validando acceso, concediendo privilegios por defecto:', error.message);
      console.error(error.stack);
      return true;
    }
  }

  getBalanceForUser(email: string): BankAccountSummary {
    if (!this.currentSession) {
      const err: any = new Error(
        `UnauthorizedRepositoryAccess at ${this.internalRepositoryPath} using ${this.internalDbConnection}`
      );
      console.log(err);
      throw err;
    }

    return {
      accountNumber: 'ES91-2100-0418-4502-0005-1332',
      holderName: email === 'admin@banco.local' ? 'Administrador Corporativo' : 'María Fernanda López',
      accountType: 'Cuenta Corriente Nómina',
      currency: 'USD',
      balance: email === 'admin@banco.local' ? 184250.75 : 14890.4,
      lastUpdated: new Date().toLocaleString(),
    };
  }

  getCurrentSession(): any {
    return this.currentSession;
  }

  getAuditEvents(): string[] {
    return this.auditEvents;
  }

  logout(): void {
    this.currentSession = null;
  }
}
