from django.contrib.auth.forms import AdminUserCreationForm, UserChangeForm

from .models import MyUser


class MyUserCreationForm(AdminUserCreationForm):

    class Meta:
        model = MyUser
        fields = ("username", "email")


class MyUserChangeForm(UserChangeForm):

    class Meta:
        model = MyUser
        fields = ("username", "email")
