"""Root URL configuration for Hodi."""

from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import include, path

from hodi.views import health_check

urlpatterns = [
    path("health/", health_check, name="health-check"),
    path("api/v1/", include("monitoring.urls")),
    path(
        "accounts/login/",
        auth_views.LoginView.as_view(
            template_name="monitoring/login.html",
            redirect_authenticated_user=True,
        ),
        name="login",
    ),
    path("accounts/logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("admin/", admin.site.urls),
    path("", include("monitoring.dashboard_urls")),
]
