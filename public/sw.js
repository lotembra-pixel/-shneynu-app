// שנינו: service worker מינימלי כדי שהאפליקציה תותקן במסך הבית.
// לא שומר שום מידע, רק מעביר בקשות לרשת.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', () => {});
