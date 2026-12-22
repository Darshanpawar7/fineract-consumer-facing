/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { Router } from '@angular/router';
import { Observable, catchError, switchMap, throwError } from 'rxjs';
import { ConsumerApiError } from '../../api/consumer-api-error';
import { OVERLAY, OverlayAdapter } from '../adapters';
import { AUDIT_EVENTS_PATH, AuditService } from '../audit/audit.service';
import { buildDetails } from '../audit/pii-scrub';
import { AuthService } from '../auth/auth.service';
import { I18nService } from '../i18n/i18n.service';
import { QUIET_ERROR_CODES } from './quiet-error-codes';

const REFRESH_URL = '/api/v1/authentication/refresh';
const GENERIC_ERROR_KEY = 'common.error.generic';
const DISMISS_KEY = 'common.action.dismiss';
const DEVICE_MISMATCH_CODE = 'error.msg.consumer.auth.device.fingerprint.forbidden';
const RATE_LIMITED_KEY = 'common.error.rateLimited';

export const errorInterceptor: HttpInterceptorFn = (req, next) => {
  const toast = inject(OVERLAY);
  const auth = inject(AuthService);
  const audit = inject(AuditService);
  const router = inject(Router);
  const i18n = inject(I18nService);

  const endSession = (error: HttpErrorResponse): Observable<never> => {
    recordApiFailure(audit, req.url, error.status);
    auth.clearSession();
    router.navigate(['/login']);
    return throwError(() => error);
  };

  const reportFailure = (error: HttpErrorResponse): Observable<never> => {
    const code = errorCode(error);
    if (error.status === 403 && code === DEVICE_MISMATCH_CODE) {
      return endSession(error);
    }
    recordApiFailure(audit, req.url, error.status);
    if (error.status === 429) {
      showToast(toast, i18n, i18n.translate(RATE_LIMITED_KEY));
    } else if (!code || !req.context.get(QUIET_ERROR_CODES).includes(code)) {
      notify(toast, i18n, error);
    }
    return throwError(() => error);
  };

  // An answer to the retried request is an ordinary answer: a refused one-time code must not sign
  // the customer out just because the access token had to be refreshed first.
  const retry = () =>
    next(req).pipe(
      catchError((error: HttpErrorResponse) =>
        isExpiredSession(error) ? endSession(error) : reportFailure(error),
      ),
    );

  return next(req).pipe(
    catchError((error: HttpErrorResponse) => {
      if (req.url.includes(AUDIT_EVENTS_PATH)) {
        return throwError(() => error);
      }

      if (req.url.includes(REFRESH_URL)) {
        return throwError(() => error);
      }

      if (!isExpiredSession(error)) {
        return reportFailure(error);
      }

      return auth.refresh().pipe(
        catchError((refreshError: HttpErrorResponse) =>
          refreshError.status === 401 || refreshError.status === 403
            ? endSession(error)
            : reportFailure(refreshError),
        ),
        switchMap(retry),
      );
    }),
  );
};

function errorCode(error: HttpErrorResponse): string | undefined {
  return (error.error as ConsumerApiError | null)?.code;
}

/** A dead access token is answered with a bare 401. A 401 with a code is a business denial. */
function isExpiredSession(error: HttpErrorResponse): boolean {
  return error.status === 401 && !errorCode(error);
}

function recordApiFailure(audit: AuditService, url: string, status: number): void {
  audit.record('API_FAILURE', buildDetails({ endpoint: endpointTemplate(url), status }));
}

const UUID_SEGMENT = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function endpointTemplate(url: string): string {
  const path = url.split('?', 1)[0].replace(/^https?:\/\/[^/]+/, '');
  return path
    .split('/')
    .map((segment) => (/^\d+$/.test(segment) || UUID_SEGMENT.test(segment) ? ':id' : segment))
    .join('/');
}

function notify(toast: OverlayAdapter, i18n: I18nService, error: HttpErrorResponse): void {
  const body = error.error as ConsumerApiError | null;
  showToast(toast, i18n, resolveMessage(i18n, body));
}

function showToast(toast: OverlayAdapter, i18n: I18nService, message: string): void {
  void toast.toast({
    message,
    duration: 5000,
    position: 'bottom',
    dismissLabel: i18n.translate(DISMISS_KEY),
  });
}

function resolveMessage(i18n: I18nService, body: ConsumerApiError | null): string {
  if (body?.code) {
    const translated = i18n.translate(body.code);
    if (translated !== body.code) {
      return translated;
    }
  }
  if (body?.defaultMessage) {
    return body.defaultMessage;
  }
  return i18n.translate(GENERIC_ERROR_KEY);
}
