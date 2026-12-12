import en from "./en.json";
import es from "./es.json";
import ca from "./ca.json";
import localeManifest from "./locales.json";

export const localeNames = localeManifest;
export type Locale = keyof typeof localeNames;
const dictionaries = { en, es, ca } as const;
export function isLocale(value: string): value is Locale { return Object.hasOwn(localeNames, value); }
export function translate(locale: Locale, key: string): string {
  const dictionary: Record<string, string> = dictionaries[locale];
  return dictionary[key] ?? en[key as keyof typeof en] ?? key;
}
