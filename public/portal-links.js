// 360 standard (2026-12-07, same pattern as ex360 #117): links to admin portals (Azure PIM, Microsoft Defender ...)
// sit at the BOTTOM of their section, after every other part of it (action buttons included), in their own sub-section
// titled "Portal links:". Never right under the section heading. el is the page's element builder.
export const portalLinks = (el, ...links) => el('div', { className: 'portal-links-block' },
  el('p', { className: 'portal-links-label', textContent: 'Portal links:' }),
  el('div', { className: 'portal-links-row' }, ...links));
export const portalLink = (el, href, text, className = 'btn') => el('a', { className, href, target: '_blank', rel: 'noopener', textContent: text });
