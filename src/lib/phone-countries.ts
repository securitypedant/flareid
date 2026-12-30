/**
 * Country calling codes for the console's phone-number rows: the admin picks a
 * country and types the national number; the row is stored as +E.164. `mask`
 * formats the national number as it is typed ('#' = one digit); countries
 * without one are shown as plain digits.
 */
export interface PhoneCountry {
  /** Calling code without the '+'. */
  code: string;
  label: string;
  mask?: string;
}

export const PHONE_COUNTRIES: PhoneCountry[] = [
  { code: "1", label: "United States / Canada", mask: "(###) ###-####" },
  { code: "44", label: "United Kingdom", mask: "#### ######" },
  { code: "61", label: "Australia", mask: "### ### ###" },
  { code: "64", label: "New Zealand" },
  { code: "353", label: "Ireland" },
  { code: "33", label: "France", mask: "# ## ## ## ##" },
  { code: "49", label: "Germany" },
  { code: "34", label: "Spain", mask: "### ### ###" },
  { code: "351", label: "Portugal", mask: "### ### ###" },
  { code: "39", label: "Italy" },
  { code: "31", label: "Netherlands", mask: "# ########" },
  { code: "32", label: "Belgium" },
  { code: "41", label: "Switzerland", mask: "## ### ## ##" },
  { code: "43", label: "Austria" },
  { code: "45", label: "Denmark", mask: "## ## ## ##" },
  { code: "46", label: "Sweden" },
  { code: "47", label: "Norway", mask: "### ## ###" },
  { code: "358", label: "Finland" },
  { code: "48", label: "Poland", mask: "### ### ###" },
  { code: "420", label: "Czechia", mask: "### ### ###" },
  { code: "30", label: "Greece" },
  { code: "90", label: "Turkey", mask: "### ### ####" },
  { code: "972", label: "Israel" },
  { code: "971", label: "United Arab Emirates" },
  { code: "966", label: "Saudi Arabia" },
  { code: "27", label: "South Africa", mask: "## ### ####" },
  { code: "234", label: "Nigeria" },
  { code: "254", label: "Kenya" },
  { code: "20", label: "Egypt" },
  { code: "91", label: "India", mask: "##### #####" },
  { code: "92", label: "Pakistan" },
  { code: "880", label: "Bangladesh" },
  { code: "86", label: "China", mask: "### #### ####" },
  { code: "852", label: "Hong Kong", mask: "#### ####" },
  { code: "886", label: "Taiwan" },
  { code: "81", label: "Japan", mask: "## #### ####" },
  { code: "82", label: "South Korea" },
  { code: "65", label: "Singapore", mask: "#### ####" },
  { code: "60", label: "Malaysia" },
  { code: "62", label: "Indonesia" },
  { code: "63", label: "Philippines", mask: "### ### ####" },
  { code: "66", label: "Thailand" },
  { code: "84", label: "Vietnam" },
  { code: "52", label: "Mexico", mask: "## #### ####" },
  { code: "55", label: "Brazil", mask: "## #####-####" },
  { code: "54", label: "Argentina" },
  { code: "56", label: "Chile" },
  { code: "57", label: "Colombia", mask: "### ### ####" },
  { code: "7", label: "Russia / Kazakhstan", mask: "### ###-##-##" },
  { code: "380", label: "Ukraine" },
];

/** Digits laid into a mask; digits beyond the mask are appended, a short number stops early. */
export function applyPhoneMask(digits: string, mask?: string): string {
  if (!mask) return digits;
  let out = "";
  let i = 0;
  for (const ch of mask) {
    if (i >= digits.length) break;
    out += ch === "#" ? digits[i++] : ch;
  }
  return out + digits.slice(i);
}

/** A stored +E.164 number split into a listed country code and the national digits; code "" when no listed country matches. */
export function splitPhone(e164: string): { code: string; national: string } {
  const digits = e164.replace(/\D/g, "");
  const match = [...PHONE_COUNTRIES].sort((a, b) => b.code.length - a.code.length).find((c) => digits.startsWith(c.code));
  return match ? { code: match.code, national: digits.slice(match.code.length) } : { code: "", national: e164 };
}

/** A row of the phone form back to +E.164 text (validated later by normalizePhone). */
export function joinPhone(code: string, number: string): string {
  const trimmed = number.trim();
  if (!trimmed) return "";
  if (!/^\d{1,4}$/.test(code)) return trimmed;
  return `+${code}${trimmed.replace(/\D/g, "")}`;
}
