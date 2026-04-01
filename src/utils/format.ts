export function formatMbps(value: number): string {
  if (value >= 1000) {
    return `${(value / 1000).toFixed(2)} Gbps`;
  }

  return `${value.toFixed(value < 10 ? 1 : 0)} Mbps`;
}

export function formatGb(value: number): string {
  if (value >= 1024) {
    return `${(value / 1024).toFixed(1)} TB`;
  }

  return `${value.toFixed(1)} GB`;
}

export function formatRelativeDate(value: string): string {
  const timestamp = new Date(value).getTime();
  const deltaMinutes = Math.max(0, Math.round((Date.now() - timestamp) / 60000));

  if (deltaMinutes < 1) {
    return 'Just now';
  }
  if (deltaMinutes < 60) {
    return `${deltaMinutes} min ago`;
  }

  const hours = Math.round(deltaMinutes / 60);
  if (hours < 24) {
    return `${hours} hr ago`;
  }

  return `${Math.round(hours / 24)} d ago`;
}

export function formatConfidence(value: number): string {
  return `${value}%`;
}

export function formatTimestamp(value: string): string {
  return new Date(value).toLocaleString([], {
    dateStyle: 'medium',
    timeStyle: 'short',
  });
}
