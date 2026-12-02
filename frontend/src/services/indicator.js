export function displayIndicator(value = '') {
  return value.replace(/^https?:/i, scheme => scheme.replace(/tt/i, 'xx')).replace(/(?<!\[)\.(?!\])/g, '[.]')
}
