import dayjs from 'dayjs'
import utc from 'dayjs/plugin/utc'
import timezone from 'dayjs/plugin/timezone'
import {useSettingStore} from "@/store/setting.js";
const settingStore = useSettingStore();
dayjs.extend(utc)
dayjs.extend(timezone)
dayjs.locale('en')
export function deviceTimeZone() {
    return Intl.DateTimeFormat().resolvedOptions().timeZone
}

/** Parse API UTC/ISO values once, then render in the browser's actual zone. */
export function localDate(time) {
    return dayjs.utc(time).tz(deviceTimeZone())
}

export function isTodayLocal(time, now = new Date()) {
    return localDate(time).isSame(localDate(now), 'day')
}

/** Shared clock formatter for mail lists and message metadata. */
export function formatTime(time, timeFormat = settingStore.timeFormat) {
    const d = localDate(time);
    return timeFormat === '12h' ? d.format('h:mm A') : d.format('HH:mm');
}

export function formatDateTime(time, timeFormat = settingStore.timeFormat) {
    return new Intl.DateTimeFormat('en', {
        dateStyle: 'medium', timeStyle: 'short', hour12: timeFormat === '12h',
        timeZone: deviceTimeZone(),
    }).format(localDate(time).toDate())
}

export function fromNow(date) {
    const d = localDate(date);
    const now = localDate(new Date());
    const diffSeconds = now.diff(d, 'second');
    const diffMinutes = now.diff(d, 'minute');
    const diffHours = now.diff(d, 'hour');
    const isToday = now.isSame(d, 'day');

    if (isToday) {
        if (diffSeconds < 60) return `Just now`;
        if (diffMinutes < 60) return `${diffMinutes} min ago`;
        if (diffHours < 2) return `${diffHours} hour${diffHours > 1 ? 's' : ''} ago`;
        return formatTime(date);
    }

    if (now.subtract(1, 'day').isSame(d, 'day')) {
        return d.format('MMM D');
    }

    return d.year() === now.year()
        ? d.format('MMM D')
        : d.format('YYYY/MM/DD');
}

export function updateNow(date) {
    if (isToday) {
        if (diffSeconds < 60) return `Just now`;
        if (diffMinutes < 60) return `${diffMinutes} min ago`;
        if (diffHours < 2) return `${diffHours} hour${diffHours > 1 ? 's' : ''} ago`;
        return d.format('hh:mm A');
    }
}

export function formatDetailDate(time) {
    const d = localDate(time);
    const now = localDate(new Date());

    const isSameYear = now.year() === d.year();

    return isSameYear
        ? d.format('ddd, MMM D, ') + formatTime(time)
        : d.format('ddd, MMM D, YYYY, ') + formatTime(time);
}

/**
 * Compact timestamp for the mobile conversation header.
 *
 * Today → clock time ("7:37 AM" / "07:37"), otherwise a short date
 * ("Sep 19"). The desktop reader keeps the full
 * `formatDetailDate` string; this is only used under the 767px breakpoint.
 */
export function formatCompactDate(time) {
    const d = localDate(time);
    const now = localDate(new Date());

    if (now.isSame(d, 'day')) {
        return formatTime(time);
    }

    if (now.year() === d.year()) {
        return d.format('MMM D');
    }

    return d.format('MMM D, YYYY');
}

/**
 * Fixed clock label for the mobile Inbox list.
 *
 * Today's mail always reads as a clock (`HH:mm` or `h:mm A`, based on the
 * personal preference) instead of relative wording, so the right column scans
 * as one aligned set of timestamps. Anything older keeps the same calendar
 * label the list already showed.
 *
 * Today is a clock; older messages show a short calendar date.
 */
export function formatListClock(time) {
    const d = localDate(time);
    const now = localDate(new Date());

    if (now.isSame(d, 'day')) return formatTime(time);

    return now.year() === d.year()
        ? d.format('MMM D')
        : d.format('YYYY/MM/DD');
}

export function tzDayjs(time) {
    return localDate(time)
}

export function toUtc(time) {
    return dayjs(time).utc()
}

