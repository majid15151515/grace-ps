import type { FastifyInstance } from 'fastify';
import { prisma } from '../../lib/prisma.js';

const sections: Record<string, string> = {
  assessments: '/api/assessments/',
  assets: '/api/assets/',
  clusters: '/api/clusters/',
  surveys: '/api/surveys/',
  threats: '/api/threats/',
  countermeasures: '/api/countermeasures/',
  templates: '/api/survey-templates/',
  reviews: '/api/assessments/?reviewStatus=IN_REVIEW',
};
export default async function maahBridge(app: FastifyInstance) {
  app.get<{ Params: { section: string } }>('/maah/:section', {
    config: { rateLimit: { max: 30, timeWindow: '1 minute' } },
  }, async (request, reply) => {
    reply.header('Cache-Control', 'private, no-store');
    const path = Object.hasOwn(sections, request.params.section) ? sections[request.params.section] : undefined;
    if (!path) return reply.code(404).send({ error: 'unknown_section' });
    const auth = request.headers.authorization;
    if (!auth || !/^Bearer [\w.-]+$/.test(auth) || auth.length > 8192) {
      return reply.code(401).send({ error: 'sign_in_required' });
    }
    const url = process.env.MAAH_AUTH_URL;
    const key = process.env.MAAH_AUTH_PUBLISHABLE_KEY;
    const ownerId = process.env.MAAH_AUTH_OWNER_ID;
    const graceEmail = process.env.MAAH_GRACE_OWNER_EMAIL;
    if (!url || !/^https:\/\/[a-z0-9]+\.supabase\.co$/.test(url) || !key || !ownerId || !graceEmail) {
      return reply.code(503).send({ error: 'integration_not_configured' });
    }
    try {
      const result = await fetch(url + '/auth/v1/user', {
        headers: { apikey: key, Authorization: auth }, redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });
      if (result.status === 401 || result.status === 403) return reply.code(401).send({ error: 'sign_in_required' });
      if (!result.ok) return reply.code(503).send({ error: 'identity_unavailable' });
      const identity = await result.json() as { id?: string; email_confirmed_at?: string; is_anonymous?: boolean; app_metadata?: { mhsc_access?: boolean } };
      if (identity.id !== ownerId || !identity.email_confirmed_at || identity.is_anonymous || identity.app_metadata?.mhsc_access !== true) return reply.code(403).send({ error: 'owner_only' });
      const owner = await prisma.user.findUnique({ where: { email: graceEmail } });
      if (!owner?.isActive) return reply.code(403).send({ error: 'grace_account_unavailable' });
      const token = app.jwt.sign({ sub: owner.id, role: owner.role, email: owner.email }, { expiresIn: '60s' });
      const response = await app.inject({
        method: 'GET', url: path,
        headers: { authorization: 'Bearer ' + token },
      });
      if (response.statusCode !== 200) return reply.code(502).send({ error: 'grace_unavailable' });
      return reply.send(response.json());
    } catch {
      return reply.code(503).send({ error: 'integration_unavailable' });
    }
  });
}
