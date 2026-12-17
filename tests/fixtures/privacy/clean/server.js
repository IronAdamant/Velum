export function buildConfig(env) {
  const apiKey = env.PUBLIC_API_KEY;
  const sortKey = "created_at";
  return { apiKey, sortKey, port: 8080 };
}
