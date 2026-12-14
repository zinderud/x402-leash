const FORMULA_PREFIX_RE = /^[\t\r ]*[=+\-@\t\r]/;

/**
 * RFC 4180 uyumlu CSV hücre kaçışlama + spreadsheet formula injection koruması.
 * =, +, -, @, TAB veya CR ile başlayan hücreleri tek tırnak (') ile etkisizleştirir.
 */
export function escapeCsvCell(raw: string | undefined | null): string {
    const value = raw ?? "";
    const neutralized = FORMULA_PREFIX_RE.test(value) ? `'${value}` : value;
    if (/[",\r\n]/.test(neutralized)) {
        return `"${neutralized.replace(/"/g, '""')}"`;
    }
    return neutralized;
}

export function formatCsvRow(cells: Array<string | undefined | null>): string {
    return cells.map((cell) => escapeCsvCell(cell)).join(",");
}
