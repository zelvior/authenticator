package com.aegis.authenticator.ui;

import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageButton;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.recyclerview.widget.RecyclerView;

import com.aegis.authenticator.R;
import com.aegis.authenticator.model.Account;
import com.aegis.authenticator.totp.Totp;
import com.google.android.material.card.MaterialCardView;

import java.util.ArrayList;
import java.util.List;

/** RecyclerView adapter for account cards. */
public class AccountAdapter extends RecyclerView.Adapter<AccountAdapter.VH> {

    public interface Listener {
        void onOpen(Account account);
        void onCopy(Account account, String code);
    }

    private final List<Account> accounts;
    private final Listener listener;

    public AccountAdapter(List<Account> accounts, Listener listener) {
        this.accounts = accounts;
        this.listener = listener;
    }

    @NonNull
    @Override
    public VH onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View v = LayoutInflater.from(parent.getContext())
                .inflate(R.layout.item_account, parent, false);
        return new VH(v);
    }

    @Override
    public void onBindViewHolder(@NonNull VH holder, int position) {
        Account a = accounts.get(position);
        holder.bind(a);
    }

    @Override
    public int getItemCount() {
        return accounts.size();
    }

    public void update(List<Account> newAccounts) {
        accounts.clear();
        accounts.addAll(newAccounts);
        notifyDataSetChanged();
    }

    class VH extends RecyclerView.ViewHolder {
        final MaterialCardView card;
        final TextView cardIcon;
        final TextView cardName;
        final TextView cardIssuer;
        final TextView code;
        final TextView timeLeft;
        final View timeDot;
        final ImageButton copyBtn;

        VH(@NonNull View itemView) {
            super(itemView);
            card = itemView.findViewById(R.id.accountCard);
            cardIcon = itemView.findViewById(R.id.cardIcon);
            cardName = itemView.findViewById(R.id.cardName);
            cardIssuer = itemView.findViewById(R.id.cardIssuer);
            code = itemView.findViewById(R.id.code);
            timeLeft = itemView.findViewById(R.id.timeLeft);
            timeDot = itemView.findViewById(R.id.timeDot);
            copyBtn = itemView.findViewById(R.id.copyBtn);

            card.setOnClickListener((v) -> {
                int pos = getBindingAdapterPosition();
                if (pos != RecyclerView.NO_POSITION) listener.onOpen(accounts.get(pos));
            });
            copyBtn.setOnClickListener((v) -> {
                int pos = getBindingAdapterPosition();
                if (pos != RecyclerView.NO_POSITION) {
                    Account a = accounts.get(pos);
                    listener.onCopy(a, a._code);
                }
            });
        }

        void bind(Account a) {
            String issuer = a.issuer == null ? "" : a.issuer;
            cardIcon.setText((issuer.isEmpty() ? "?" : issuer.substring(0, 1)).toUpperCase());
            cardName.setText(a.account);
            cardIssuer.setText(issuer.isEmpty() ? "Unknown issuer" : issuer);
            code.setText(a._code == null ? "—" : a._code);

            if (a._secondsLeft != null) {
                int left = a._secondsLeft;
                timeLeft.setText(left + "s");
                if (left <= 5) {
                    timeLeft.setTextColor(androidx.core.content.ContextCompat.getColor(
                            itemView.getContext(), R.color.danger));
                    timeDot.setBackgroundResource(R.drawable.bg_dot_danger);
                } else {
                    timeLeft.setTextColor(androidx.core.content.ContextCompat.getColor(
                            itemView.getContext(), R.color.text_dim));
                    timeDot.setBackgroundResource(R.drawable.bg_dot);
                }
            } else {
                timeLeft.setText("30s");
            }
        }
    }
}
