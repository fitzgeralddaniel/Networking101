// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  integrations: [
    starlight({
      title: 'Networking101 — Fundamentals Course',
      description:
        'An engineering-first, hands-on networking course with interactive browser widgets and deterministic Scapy + tshark packet labs.',
      customCss: ['./src/styles/custom.css'],
      sidebar: [
        {
          label: 'Getting Started',
          items: [{ autogenerate: { directory: 'getting-started' } }],
        },
        {
          label: 'Course Modules',
          items: [{ autogenerate: { directory: 'modules' } }],
        },
        {
          label: 'Lab Captures',
          items: [{ autogenerate: { directory: 'labs' } }],
        },
        {
          label: 'Reference',
          items: [{ autogenerate: { directory: 'reference' } }],
        },
        {
          label: 'Instructor Resources',
          items: [{ autogenerate: { directory: 'instructor' } }],
        },
      ],
    }),
  ],
});
