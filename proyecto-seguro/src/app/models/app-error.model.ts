export type ErrorCode =
  | 'AUTH_INVALID_CREDENTIALS'
  | 'AUTH_SERVICE_UNAVAILABLE'
  | 'DB_CONNECTION_ERROR'
  | 'SESSION_INTEGRITY_ERROR'
  | 'ACCESS_DENIED'
  | 'VALIDATION_ERROR'
  | 'UNEXPECTED_ERROR';

export interface SafeUserError {
  code: ErrorCode;
  correlationId: string;
  publicMessage: string;
  timestamp: string;
}

/**
 * Excepción de dominio tipada que separa el mensaje seguro para el usuario
 * del contexto interno de diagnóstico (CWE-209).
 */
export class AppError extends Error {
  readonly code: ErrorCode;
  readonly correlationId: string;
  readonly publicMessage: string;
  readonly httpStatus: number;

  constructor(
    code: ErrorCode,
    publicMessage: string,
    internalReason: string,
    httpStatus = 500,
  ) {
    super(internalReason);
    this.name = 'AppError';
    this.code = code;
    this.publicMessage = publicMessage;
    this.httpStatus = httpStatus;
    this.correlationId = AppError.createCorrelationId();
  }

  private static createCorrelationId(): string {
    const randomPart = Math.random().toString(36).slice(2, 8).toUpperCase();
    return `ERR-${Date.now().toString(36).toUpperCase()}-${randomPart}`;
  }
}
