// Output formats: aligned text table, JSON and Markdown.

const LABEL = { ok: 'OK', info: 'INFO', warn: 'WARN', error: 'ERROR' };
const COLOR = { ok: 32, info: 36, warn: 33, error: 31 };

const paint = (on, code, text) => (on ? `\u001b[${code}m${text}\u001b[0m` : text);

function plural(n, word) {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

/** Word-wrap `text` to `width`, indenting lines after the first by `indent`. */
export function wrap(text, width, indent) {
  if (!width || width <= indent + 20) return text;
  const lines = [];
  let line = '';
  for (const word of String(text).split(/\s+/)) {
    if (line && (line.length + 1 + word.length) > width - indent) {
      lines.push(line);
      line = word;
    } else {
      line = line ? `${line} ${word}` : word;
    }
  }
  if (line) lines.push(line);
  return lines.join(`\n${' '.repeat(indent)}`);
}

function summaryText(report) {
  const s = report.summary;
  return `${s.ok} ok, ${s.info} info, ${plural(s.warn, 'warning')}, ${plural(s.error, 'error')}`;
}

function allChecks(report) {
  return [...report.checks, report.propagation].filter(Boolean);
}

// Text ---------------------------------------------------------------------

export function formatTable(report, { color = false, width = 100 } = {}) {
  const out = [];
  const status = paint(color, COLOR[report.status], LABEL[report.status]);
  out.push(`${paint(color, 1, report.domain)}  ${status}  (${summaryText(report)})`);
  out.push(`Checked ${report.checkedAt.replace('T', ' ').slice(0, 19)} UTC via ${report.resolver.name} resolver in ${report.durationMs} ms`);
  out.push('');

  out.push(paint(color, 1, 'RECORDS'));
  for (const [type, r] of Object.entries(report.records)) {
    const values = r.error ? [`(lookup failed: ${r.error})`] : r.values.length ? r.values : ['-'];
    values.forEach((v, i) => out.push(`  ${(i === 0 ? type : '').padEnd(6)} ${v}`));
  }
  out.push('');

  out.push(paint(color, 1, 'CHECKS'));
  const titleWidth = Math.max(...allChecks(report).map((c) => c.title.length));
  const indent = 2 + 6 + 1 + titleWidth + 2;
  for (const check of allChecks(report)) {
    for (const f of check.findings) {
      const label = paint(color, COLOR[f.status], LABEL[f.status].padEnd(6));
      out.push(`  ${label} ${check.title.padEnd(titleWidth)}  ${wrap(f.message, width, indent)}`);
    }
  }

  if (report.propagation) {
    out.push('');
    const names = Object.fromEntries(report.propagation.resolvers.map((r) => [r.id, r.name]));
    out.push(paint(color, 1, `PROPAGATION (${report.propagation.resolvers.map((r) => r.name).join(', ')})`));
    for (const [type, t] of Object.entries(report.propagation.types)) {
      const errors = Object.entries(t.answers).filter(([, a]) => a.error);
      let text;
      if (t.consistent) {
        const values = t.groups[0]?.values ?? [];
        text = `${paint(color, COLOR.ok, 'same')} ${values.length ? values.join(', ') : '-'}`;
      } else {
        text = `${paint(color, COLOR.warn, 'differs')} ${t.groups.map((g) => `${g.resolvers.map((id) => names[id]).join(', ')}: ${g.values.join(', ') || '-'}`).join(' | ')}`;
      }
      if (errors.length) text += `  (${errors.map(([id, a]) => `${names[id]}: ${a.error}`).join(', ')})`;
      out.push(`  ${type.padEnd(6)} ${wrap(text, width, 9)}`);
    }
  }
  return out.join('\n');
}

// JSON ---------------------------------------------------------------------

export function formatJson(reports) {
  return JSON.stringify(reports.length === 1 ? reports[0] : reports, null, 2);
}

// Markdown -----------------------------------------------------------------

const cell = (text) => String(text).replace(/\|/g, '\\|').replace(/\n/g, '<br>');

export function formatMarkdown(report) {
  const out = [];
  out.push(`## DNS report for ${report.domain}`);
  out.push('');
  out.push(`**Status: ${LABEL[report.status]}** (${summaryText(report)}). Checked ${report.checkedAt.replace('T', ' ').slice(0, 16)} UTC via the ${report.resolver.name} resolver.`);
  out.push('');
  out.push('### Records');
  out.push('');
  out.push('| Type | Value |');
  out.push('| --- | --- |');
  for (const [type, r] of Object.entries(report.records)) {
    const value = r.error ? `lookup failed: ${r.error}` : r.values.length ? r.values.map((v) => `\`${v}\``).join('<br>') : '-';
    out.push(`| ${type} | ${cell(value)} |`);
  }
  out.push('');
  out.push('### Checks');
  out.push('');
  out.push('| Status | Check | Result |');
  out.push('| --- | --- | --- |');
  for (const check of allChecks(report)) {
    for (const f of check.findings) out.push(`| ${LABEL[f.status]} | ${cell(check.title)} | ${cell(f.message)} |`);
  }
  if (report.propagation) {
    const resolvers = report.propagation.resolvers;
    out.push('');
    out.push('### Propagation');
    out.push('');
    out.push(`| Type | ${resolvers.map((r) => cell(r.name)).join(' | ')} |`);
    out.push(`| --- | ${resolvers.map(() => '---').join(' | ')} |`);
    for (const [type, t] of Object.entries(report.propagation.types)) {
      const cells = resolvers.map((r) => {
        const a = t.answers[r.id];
        if (a.error) return `failed: ${a.error}`;
        return a.values.length ? a.values.map((v) => `\`${v}\``).join('<br>') : '-';
      });
      out.push(`| ${type}${t.consistent ? '' : ' (differs)'} | ${cells.map(cell).join(' | ')} |`);
    }
  }
  return out.join('\n');
}
