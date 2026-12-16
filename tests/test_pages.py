"""Ochiq sahifalar."""
from django.test import TestCase
from django.urls import reverse


class PrivacyPage(TestCase):
    def test_privacy_is_public(self):
        # Google OAuth "Branding" talabi: maxfiylik siyosati kirmasdan ochilishi kerak
        r = self.client.get(reverse('privacy'))
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, 'Maxfiylik siyosati')

    def test_login_page_links_to_privacy(self):
        self.assertContains(self.client.get(reverse('login')), reverse('privacy'))
