import { Injectable, signal } from '@angular/core';
import { ErrorCode } from '../models/app-error.model';

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  severity: 'INFO' | 'WARN' | 'ERROR';
  eventType: string;
  correlationId?: string;
  code?: ErrorCode;
  summary: string;
}

@Injectable({
  providedIn: 'root',
})
export class AuditLoggerService {
  private readonly entriesSignal = signal<AuditLogEntry[]>([]);
  readonly entries = this.entriesSignal.asReadonly();

  recordInfo(eventType: string, summary: string): void {
    this.appendEntry({
      id: this.buildId(),
      timestamp: new Date().toISOString(),
      severity: 'INFO',
      eventType,
      summary: this.redactSensitivePatterns(summary),
    });
  }

  recordSecurityWarning(
    eventType: string,
    summary: string,
    code?: ErrorCode,
    correlationId?: string,
  ): void {
    this.appendEntry({
      id: this.buildId(),
      timestamp: new Date().toISOString(),
      severity: 'WARN',
      eventType,
      code,
      correlationId,
      summary: this.redactSensitivePatterns(summary),
    });
  }

  recordError(
    eventType: string,
    summary: string,
    code: ErrorCode,
    correlationId: string,
  ): void {
    this.appendEntry({
      id: this.buildId(),
      timestamp: new Date().toISOString(),
      severity: 'ERROR',
      eventType,
      code,
      correlationId,
      summary: this.redactSensitivePatterns(summary),
    });
  }

  private appendEntry(entry: AuditLogEntry): void {
    this.entriesSignal.update((current) => [entry, ...current].slice(0, 25));
  }

  private redactSensitivePatterns(text: string): string {
    return text
      .replace(/postgresql:\/\/\S+/gi, '[REDACTED_CONNECTION_URI]')
      .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED_TOKEN]');
  }

  private buildId(): string {
    return `AUD-${Math.random().toString(36).slice(2, 8).toUpperCase()}`;
  }
}
