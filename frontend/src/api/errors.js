export function apiError(error) {
  const detail = error?.response?.data?.error;
  if (detail) return `${detail.code}: ${detail.message}`;
  if (error?.response?.status === 422) return "Validation error: check the submitted values.";
  return error?.message || "Request failed";
}
