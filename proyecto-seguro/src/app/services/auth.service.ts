import { Injectable } from '@angular/core';
import { AppError } from '../models/app-error.model';
import { AuditLoggerService } from './audit-logger.service';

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

interface DemoAccountRecord {
  role: 'USER' | 'ADMIN';
  holderName: string;
  expectedDigest: string;
  balance: number;
}

const DEMO_ACCOUNTS: Readonly<Record<string, DemoAccountRecord>> = {
  'cliente@banco.local': {
    role: 'USER',
    holderName: 'María Fernanda López',
    expectedDigest: '39cf682a3ee6a0093ffad3f699975fdd6b1874bf9162876dfcf2188f53327ad8',
    balance: 14890.4,
  },
  'admin@banco.local': {
    role: 'ADMIN',
    holderName: 'Administrador Corporativo',
    expectedDigest: 'b69da53111a5f3321c827317dcc76f33f5d20ea3f8d0c15c57be315e90c8072b',
    balance: 184250.75,
  },
};

@Injectable({
  providedIn: 'root',
})
export class AuthService {
  private currentSession: AuthSession | null = null;

  constructor(private readonly auditLogger: AuditLoggerService) {}

  async login(email: string, credentialInput: string): Promise<AuthSession> {
    const normalizedEmail = email.trim().toLowerCase();
    if (!normalizedEmail || !credentialInput) {
      throw new AppError(
        'VALIDATION_ERROR',
        'Debe ingresar su correo y credencial de acceso.',
        'Empty login credentials submitted',
        400,
      );
    }

    const account = DEMO_ACCOUNTS[normalizedEmail];
    const submittedDigest = await this.computeSha256Hex(`${normalizedEmail}:${credentialInput}`);

    if (!account || submittedDigest !== account.expectedDigest) {
      this.auditLogger.recordSecurityWarning(
        'AUTH_LOGIN_REJECTED',
        `Intento de acceso rechazado para ${normalizedEmail}.`,
        'AUTH_INVALID_CREDENTIALS',
      );
      throw new AppError(
        'AUTH_INVALID_CREDENTIALS',
        'Credenciales inválidas. Verifique los datos ingresados e intente nuevamente.',
        'Credential verification failed',
        401,
      );
    }

    const issuedToken =
      account.role === 'ADMIN'
        ? 'jwt.admin.verified-session-claims'
        : 'jwt.user.verified-session-claims';

    this.currentSession = {
      user: normalizedEmail,
      role: account.role,
      token: issuedToken,
      authenticatedAt: new Date().toISOString(),
    };

    this.auditLogger.recordInfo(
      'AUTH_LOGIN_SUCCESS',
      `Sesión autenticada correctamente para ${normalizedEmail} (${account.role}).`,
    );

    return this.currentSession;
  }

  /**
   * Simula un fallo de infraestructura de base de datos manejado con SSDLC:
   * nunca expone cadenas de conexión, SQL, rutas ni stack traces (CWE-209 remediado).
   */
  simulateDatabaseCrash(): never {
    throw new AppError(
      'DB_CONNECTION_ERROR',
      'El servicio de consulta bancaria no está disponible temporalmente. Por favor, intente más tarde.',
      'Simulated downstream database timeout',
      503,
    );
  }

  /**
   * Remediación CWE-390: Nunca silenciar excepciones en bloques catch vacíos.
   * Valida la integridad de la sesión y falla de forma segura registrando el evento.
   */
  verifySessionIntegrity(sessionPayload: string): boolean {
    try {
      const parsed: unknown = JSON.parse(sessionPayload);
      if (
        typeof parsed !== 'object' ||
        parsed === null ||
        !('token' in parsed) ||
        typeof (parsed as { token: unknown }).token !== 'string'
      ) {
        this.auditLogger.recordSecurityWarning(
          'SESSION_INTEGRITY_INVALID_SCHEMA',
          'Estructura de sesión inválida detectada; sesión invalidada.',
          'SESSION_INTEGRITY_ERROR',
        );
        this.currentSession = null;
        return false;
      }

      this.auditLogger.recordInfo(
        'SESSION_INTEGRITY_OK',
        'Integridad de sesión verificada correctamente.',
      );
      return true;
    } catch (error: unknown) {
      const reason = error instanceof Error ? error.name : 'ParseError';
      this.auditLogger.recordError(
        'SESSION_INTEGRITY_FAILURE',
        `Fallo al verificar integridad de sesión (${reason}). Se revoca la sesión por seguridad.`,
        'SESSION_INTEGRITY_ERROR',
        `SEC-${Date.now().toString(36).toUpperCase()}`,
      );
      this.currentSession = null;
      return false;
    }
  }

  /**
   * Remediación CWE-636 (Fail-Closed):
   * Ante cualquier excepción o indisponibilidad del servicio de autenticación,
   * SIEMPRE deniega el acceso (retorna false) y registra el incidente.
   */
  validateAccess(token: string): boolean {
    try {
      if (!token || token === 'SIMULATE_AUTH_OUTAGE') {
        throw new AppError(
          'AUTH_SERVICE_UNAVAILABLE',
          'No fue posible verificar los permisos con el servicio de identidad.',
          'Auth introspection microservice unavailable',
          503,
        );
      }

      const segments = token.split('.');
      if (segments.length !== 3) {
        throw new AppError(
          'ACCESS_DENIED',
          'Token de acceso con formato inválido.',
          'Malformed token segments',
          403,
        );
      }

      const isAdmin = segments[1] === 'admin' && this.currentSession?.role === 'ADMIN';
      if (!isAdmin) {
        this.auditLogger.recordInfo(
          'AUTHZ_ADMIN_DENIED',
          'Acceso administrativo denegado para usuario estándar.',
        );
      }
      return isAdmin;
    } catch (error: unknown) {
      const appErr =
        error instanceof AppError
          ? error
          : new AppError(
              'ACCESS_DENIED',
              'Acceso denegado por fallo en la validación de seguridad.',
              'Unexpected validation failure',
              403,
            );

      this.auditLogger.recordError(
        'AUTHZ_FAIL_CLOSED',
        `Fail-Closed activado: acceso administrativo denegado (${appErr.code}).`,
        appErr.code,
        appErr.correlationId,
      );

      // Fail-Closed: nunca otorgar privilegios ante excepciones
      return false;
    }
  }

  getBalanceForCurrentSession(): BankAccountSummary {
    if (!this.currentSession) {
      throw new AppError(
        'ACCESS_DENIED',
        'Debe iniciar sesión con una cuenta válida para consultar su saldo.',
        'Unauthenticated balance inquiry attempt',
        401,
      );
    }

    const account = DEMO_ACCOUNTS[this.currentSession.user];
    if (!account) {
      throw new AppError(
        'ACCESS_DENIED',
        'No se encontró una cuenta asociada a la sesión activa.',
        'Unknown account owner in session',
        404,
      );
    }

    return {
      accountNumber: 'ES91-2100-0418-4502-0005-1332',
      holderName: account.holderName,
      accountType: 'Cuenta Corriente Nómina',
      currency: 'USD',
      balance: account.balance,
      lastUpdated: new Date().toLocaleString(),
    };
  }

  getCurrentSession(): AuthSession | null {
    return this.currentSession;
  }

  logout(): void {
    if (this.currentSession) {
      this.auditLogger.recordInfo(
        'AUTH_LOGOUT',
        `Sesión cerrada de forma segura para ${this.currentSession.user}.`,
      );
    }
    this.currentSession = null;
  }

  private async computeSha256Hex(value: string): Promise<string> {
    const encoded = new TextEncoder().encode(value);
    const hashBuffer = await globalThis.crypto.subtle.digest('SHA-256', encoded);
    return Array.from(new Uint8Array(hashBuffer))
      .map((byte) => byte.toString(16).padStart(2, '0'))
      .join('');
  }
}
