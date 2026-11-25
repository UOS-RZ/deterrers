from django.contrib import admin
from django.contrib.auth.admin import UserAdmin

from .forms import MyUserCreationForm, MyUserChangeForm
from .models import MyUser


class MyUserAdmin(UserAdmin):
    add_form = MyUserCreationForm
    form = MyUserChangeForm
    model = MyUser
    list_display = ["email", "username", ]
    #which fields and in what order they are displayed in the admin panel when adding a new user
    add_fieldsets = (
        (None, {
            "fields": ("username", "email", "usable_password", "password1", "password2"),
        }),
    )


admin.site.register(MyUser, MyUserAdmin)
