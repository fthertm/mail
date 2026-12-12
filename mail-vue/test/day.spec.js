import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'

let formatListClock

beforeAll(async () => {
  setActivePinia(createPinia())
  ;({ formatListClock } = await import('../src/utils/day.js'))
})

afterEach(() => {
  vi.useRealTimers()
})

describe('formatListClock', () => {
  it('shows the short English date for earlier mail in the current year', () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2026-06-15T12:00:00Z'))

    expect(formatListClock('2026-06-14T12:00:00Z')).toBe('Jun 14')
  })

  it('adds the year for mail from an earlier year', () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2026-06-15T12:00:00Z'))

    expect(formatListClock('2025-12-31T12:00:00Z')).toBe('2025/12/31')
  })
})
