// The interface ships in English only (src/i18n/en.js).
export const SUPPORTED_LOCALES = ['en']

export const DEFAULT_LOCALE = 'en'

/**
 * "en" / "en-US" -> "en"; anything else (including a language that used to be
 * offered and is still saved in localStorage) -> null.
 */
export function normalizeLocale(tag) {
    if (typeof tag !== 'string' || !tag) return null
    const base = tag.trim().toLowerCase().split('-')[0]
    return SUPPORTED_LOCALES.includes(base) ? base : null
}

/**
 * A saved, supported preference wins; anything else (an empty value, or a
 * language that is no longer shipped) becomes English.
 */
export function resolveLocale(saved) {
    return normalizeLocale(saved) || DEFAULT_LOCALE
}

/** Keep <html lang> aligned with the UI language. */
export function applyDocumentLocale(locale) {
    if (typeof document === 'undefined') return
    document.documentElement.lang = locale || DEFAULT_LOCALE
}
