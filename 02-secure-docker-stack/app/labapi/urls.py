from django.urls import path

from . import views

urlpatterns = [
    path("", views.index),
    path("health", views.health),
    path("info", views.info),
    path("echo", views.echo),
]
