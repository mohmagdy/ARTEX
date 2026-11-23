// Mock 开About.构建期注In 公开变量 (NEXT_PUBLIC_ before缀才at浏览器可读).
// Vercel 上设 NEXT_PUBLIC_MOCK=1 即整站走 mock, None需after端.
export const MOCK = process.env.NEXT_PUBLIC_MOCK === "1";
