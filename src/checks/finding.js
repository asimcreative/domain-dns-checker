// Shared shape for check results.

export const LEVELS = ['ok', 'info', 'warn', 'error'];

/** { status, message, details } with status one of LEVELS. */
export function finding(status, message, details = []) {
  if (!LEVELS.includes(status)) throw new Error(`Unknown status ${status}`);
  return { status, message, details };
}

/** The worst status of a list of findings ('ok' when empty). */
export function worst(findings) {
  return findings.reduce((acc, f) => (LEVELS.indexOf(f.status) > LEVELS.indexOf(acc) ? f.status : acc), 'ok');
}
